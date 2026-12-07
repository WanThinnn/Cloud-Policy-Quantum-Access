"""Explicit, resumable CoverCrypt catalog growth using the upstream contract."""
import copy
import json
import logging

from django.conf import settings
import requests

from .covercrypt_config import (
    AUTHORITY_HISTORY_KEY, build_covercrypt_configuration, canonical_json, configuration_from_manifest,
    dimension_values, make_configuration, parse_keyset_manifest, require_additive_configuration,
)
from .cpabe_service import COVERCRYPT_MANIFEST_KEY, COVERCRYPT_NATIVE_KEYSET_ID, CPABEError, CoverCryptVaultRoute, cpabe_service
from .vault_service import vault_service
from .vault_abe_contract import parse_public_authority

logger = logging.getLogger(__name__)
GROWTH_KEY = 'COVERCRYPT_GROWTH_OPERATION_v1'
SUCCESSOR_KEY = 'covercrypt_growth_successor'


class CoverCryptGrowthError(CPABEError):
    """A deliberately public catalog-update error, with no native response data."""


def verify_growth_capability(service, mount, operation, headers, *, optional=False):
    response = requests.get(f'{vault_service.get_addr}/v1/{mount}/{operation}', headers=headers,
                            params={'help': '1'}, verify=service._vault_verify, timeout=15)
    if response.status_code == 404:
        if optional:
            return False
        minimum = 'v6.2.1-beta' if operation == 'add_attributes' else 'v6.2.0'
        raise CoverCryptGrowthError(
            f'The deployed Vault plugin does not support {operation}. Deploy the matched upstream {minimum} '
            'or newer plugin/native artifacts, then retry attribute synchronization.'
        )
    if response.status_code == 403:
        raise CoverCryptGrowthError('Vault permission for attribute growth is missing. Ask the operator to grant the active mount growth endpoints.')
    response.raise_for_status()
    try:
        document = response.json()['openapi']
        schema = document['paths'][f'/{operation}']['post']['requestBody']['content']['application/json']['schema']
        if '$ref' in schema:
            prefix = '#/components/schemas/'
            if not schema['$ref'].startswith(prefix):
                raise ValueError()
            schema = document['components']['schemas'][schema['$ref'][len(prefix):]]
        fields = schema['properties']
        required = ('dimension_json',) if operation == 'add_dimension' else ('dimension',)
        if any(fields[name]['type'] != 'string' for name in required):
            raise ValueError()
        if operation == 'add_attributes':
            if fields['attributes']['type'] != 'array' or fields['attributes']['items']['type'] != 'string':
                raise ValueError()
        elif operation == 'add_attribute' and fields['attribute']['type'] != 'string':
            raise ValueError()
    except (KeyError, ValueError, TypeError):
        raise CoverCryptGrowthError('The Vault plugin does not advertise the required attribute growth contract. Upgrade the matched plugin/native release.') from None
    return True


def enabled():
    return str(getattr(settings, 'CPABE_SCHEME', 'ac17')).lower() == 'covercrypt'


def catalog_status():
    if not enabled():
        return {'enabled': False, 'pending': False}
    try:
        desired = build_covercrypt_configuration()
        key = COVERCRYPT_MANIFEST_KEY if getattr(settings, 'USE_VAULT_ABE_PLUGIN', False) else f'COVERCRYPT_KEYSET_MANIFEST_{COVERCRYPT_NATIVE_KEYSET_ID}'
        manifest = parse_keyset_manifest(vault_service.get_secrets([key]).get(key))
        previous = configuration_from_manifest(manifest)
        pending = previous.fingerprint != desired.fingerprint
        return {'enabled': True, 'pending': pending,
                'message': 'Attribute changes are saved but not synchronized. Click Update CoverCrypt attributes when you finish editing.' if pending else 'Attribute definitions and values are synchronized with CoverCrypt.'}
    except (ValueError, CPABEError, RuntimeError, requests.RequestException):
        return {'enabled': True, 'pending': True,
                'message': 'Attribute synchronization needs verification. Initialize or recover the CoverCrypt authority before applying changes.'}


def next_growth(previous, desired, *, batch=False):
    """Plan one additive step; each step gets a durable intent before Vault changes."""
    require_additive_configuration(previous, desired)
    existing = dimension_values(previous)
    dimensions = copy.deepcopy(previous.dimensions)
    for dimension in desired.dimensions:
        name = dimension['name']
        if name not in existing:
            dimensions.append(dimension)
            dimensions.sort(key=lambda item: item['name'])
            versions = {item['name']: desired.attribute_versions[item['name']] for item in dimensions}
            return ('add_dimension', {'dimension_json': canonical_json(dimension)}, make_configuration(dimensions, versions))
        missing = [value for value in dimension['attributes'] if value not in existing[name]]
        if missing:
            values = missing[:256] if batch else missing[:1]
            next(item for item in dimensions if item['name'] == name)['attributes'].extend(values)
            versions = {item['name']: desired.attribute_versions[item['name']] for item in dimensions}
            operation = 'add_attributes' if batch and len(values) > 1 else 'add_attribute'
            payload = {'dimension': name, 'attributes': values} if operation == 'add_attributes' else {
                'dimension': name, 'attribute': values[0]}
            return operation, payload, make_configuration(dimensions, versions)
    return None


def update_catalog(*, desired=None, progress=lambda message: None):
    """Only called by an authenticated, explicitly authorized button action."""
    if not enabled():
        return {'enabled': False, 'pending': False, 'message': 'CoverCrypt update skipped for this scheme.'}
    desired = desired or build_covercrypt_configuration()
    service = cpabe_service
    if not getattr(settings, 'USE_VAULT_ABE_PLUGIN', False):
        return update_native_catalog(service, desired)
    headers = {'X-Vault-Token': vault_service.get_token}
    capabilities = {}

    def supports(mount, operation, *, optional=False):
        key = (mount, operation)
        if key not in capabilities:
            capabilities[key] = verify_growth_capability(service, mount, operation, headers, optional=optional)
        return capabilities[key]

    for _ in range(256):
        progress('Checking saved attribute definitions and values against CoverCrypt…')
        state = service._covercrypt_authority_state()
        state[GROWTH_KEY] = vault_service.get_secrets([GROWTH_KEY]).get(GROWTH_KEY)
        journal = state[GROWTH_KEY]
        if journal is None:
            previous = service._verify_covercrypt_record(state, headers)
            step = next_growth(previous.configuration, desired)
            if step is not None and step[0] == 'add_attribute':
                candidate = next_growth(previous.configuration, desired, batch=True)
                if candidate[0] == 'add_attributes' and supports(previous.mount, 'add_attributes', optional=True):
                    step = candidate
            if step is None:
                record = service._covercrypt_record(CoverCryptVaultRoute(previous.mount, desired, previous.authority))
                if all(state.get(key) == value for key, value in record.items()):
                    return {'enabled': True, 'pending': False, 'message': 'Attribute definitions and values are synchronized with CoverCrypt.'}
                if not vault_service.compare_and_put_secrets(state, record):
                    raise CPABEError('CoverCrypt changed concurrently. Click Update CoverCrypt again.')
                return {'enabled': True, 'pending': False, 'message': 'Attribute definitions and values were synchronized with CoverCrypt.'}
            operation, payload, intermediate = step
            supports(previous.mount, operation)
            journal = {'before': service._covercrypt_record(previous), 'operation': operation, 'payload': payload,
                       'after': intermediate.as_dict()}
            if not vault_service.compare_and_put_secrets(state, {GROWTH_KEY: journal}):
                raise CPABEError('Another CoverCrypt update is in progress. Retry after it finishes.')
            state[GROWTH_KEY] = journal
        # The KV intent is committed before the non-transactional plugin call.
        # A lost response is recovered by reading the expected next identity,
        # never by setup or by accepting an arbitrary configuration change.
        previous_manifest = parse_keyset_manifest(journal['before'][COVERCRYPT_MANIFEST_KEY])
        previous_config = configuration_from_manifest(previous_manifest)
        require_additive_configuration(previous_config, desired)
        after = journal['after']
        intermediate = make_configuration(after['config']['dimensions'], after['attribute_versions'])
        require_additive_configuration(intermediate, desired)
        planned = next_growth(previous_config, intermediate, batch=journal['operation'] == 'add_attributes')
        if planned is None or (journal['operation'], journal['payload']) != planned[:2]:
            raise CPABEError('Invalid CoverCrypt growth intent; operator recovery is required.')
        mount = service._covercrypt_record_mount(journal['before'])
        supports(mount, journal['operation'])
        old_revision = previous_manifest['authority_revision']
        try:
            authority = service._read_vault_authority('covercrypt', headers, previous_config, mount=mount)
        except ValueError:
            authority = None
        committed_authority = None
        if authority is not None:
            if (authority.fingerprint != previous_manifest['public_key_fingerprint'] or
                    authority.revision != old_revision or authority.verifier != journal['before'].get('PQC_PK_COVERCRYPT')):
                raise CPABEError('The CoverCrypt authority changed before growth.')
            if journal['operation'] == 'add_dimension':
                name = json.loads(journal['payload']['dimension_json'])['name']
                progress(f'Adding attribute {name} and its values to CoverCrypt…')
            elif journal['operation'] == 'add_attribute':
                progress(f'Adding value {journal["payload"]["attribute"]} to attribute {journal["payload"]["dimension"]} in CoverCrypt…')
            else:
                progress(f'Adding {len(journal["payload"]["attributes"])} values to attribute {journal["payload"]["dimension"]} in CoverCrypt…')
            try:
                response = requests.put(
                    f'{vault_service.get_addr}/v1/{mount}/{journal["operation"]}', headers=headers,
                    json=journal['payload'], verify=service._vault_verify, timeout=310,
                )
                response.raise_for_status()
                # Upstream returns public metadata only after committing storage.
                # Validate it exactly as a GET; never trust an unchecked response.
                committed_authority = parse_public_authority(response.json()['data'], 'covercrypt', intermediate)
            except requests.RequestException:
                # Duplicate concurrent calls are rejected by upstream; verify
                # whether this exact step committed before reporting failure.
                pass
        progress('Verifying the new attribute definitions and values in CoverCrypt…')
        authority = committed_authority or service._read_vault_authority('covercrypt', headers, intermediate, mount=mount)
        if (authority is None or authority.revision != old_revision + 1 or
                authority.fingerprint == previous_manifest['public_key_fingerprint'] or
                authority.pqc != previous_manifest['pqc_enabled'] or
                authority.verifier != journal['before'].get('PQC_PK_COVERCRYPT')):
            raise CPABEError('CoverCrypt update could not be verified. Check Vault permissions/plugin and retry.')
        finished = next_growth(intermediate, desired) is None
        record = service._covercrypt_record(CoverCryptVaultRoute(mount, desired if finished else intermediate, authority))
        history = state.get(AUTHORITY_HISTORY_KEY) or {}
        if not isinstance(history, dict):
            raise CPABEError('Invalid CoverCrypt authority history.')
        identity = f'{previous_manifest["public_key_fingerprint"]}:{old_revision}'
        retired = {**journal['before'], SUCCESSOR_KEY: f'{authority.fingerprint}:{authority.revision}'}
        record.update({AUTHORITY_HISTORY_KEY: {**history, identity: retired}, GROWTH_KEY: None})
        if not vault_service.compare_and_put_secrets(state, record):
            raise CPABEError('CoverCrypt metadata changed concurrently. Retry to verify its committed state.')
        if finished:
            return {'enabled': True, 'pending': False, 'message': 'Attribute definitions and values were synchronized with CoverCrypt.'}
    raise CPABEError('CoverCrypt batch limit reached. Click Update CoverCrypt again to continue.')


def resolve_grown_route(service, state, identity, headers):
    """Follow only recorded additive transitions; retain the historical mapper."""
    history = state.get(AUTHORITY_HISTORY_KEY) or {}
    record = history.get(identity, state)
    original = parse_keyset_manifest(record[COVERCRYPT_MANIFEST_KEY])
    if identity != f'{original["public_key_fingerprint"]}:{original["authority_revision"]}':
        raise CPABEError('Unknown CoverCrypt authority identity.')
    configuration = configuration_from_manifest(original)
    seen = set()
    while SUCCESSOR_KEY in record:
        if identity in seen or len(seen) >= 1024:
            raise CPABEError('Invalid CoverCrypt growth history.')
        seen.add(identity)
        successor = record[SUCCESSOR_KEY]
        candidate = history.get(successor, state)
        before = parse_keyset_manifest(record[COVERCRYPT_MANIFEST_KEY])
        after = parse_keyset_manifest(candidate[COVERCRYPT_MANIFEST_KEY])
        if (successor != f'{after["public_key_fingerprint"]}:{after["authority_revision"]}' or
                before['vault_mount'] != after['vault_mount'] or
                after['authority_revision'] != before['authority_revision'] + 1 or
                record.get('PQC_PK_COVERCRYPT') != candidate.get('PQC_PK_COVERCRYPT') or
                before['pqc_enabled'] != after['pqc_enabled']):
            raise CPABEError('Inconsistent CoverCrypt growth history.')
        require_additive_configuration(configuration_from_manifest(before), configuration_from_manifest(after))
        identity, record = successor, candidate
    route = service._verify_covercrypt_record(record, headers)
    return CoverCryptVaultRoute(route.mount, configuration, route.authority)


def update_native_catalog(service, desired):
    """Native growth publishes its matched key pair with KV CAS; never writes files."""
    import base64
    import ctypes
    import hashlib
    from .cpabe_service import COVERCRYPT_NATIVE_KEYSET_ID, COVERCRYPT_NATIVE_PK_KEY, COVERCRYPT_NATIVE_MSK_KEY
    from .covercrypt_config import build_keyset_manifest

    manifest_key = f'COVERCRYPT_KEYSET_MANIFEST_{COVERCRYPT_NATIVE_KEYSET_ID}'
    state = vault_service.get_secrets([manifest_key, COVERCRYPT_NATIVE_PK_KEY, COVERCRYPT_NATIVE_MSK_KEY])
    manifest = parse_keyset_manifest(state.get(manifest_key))
    previous = configuration_from_manifest(manifest)
    require_additive_configuration(previous, desired)
    pk = base64.b64decode(state[COVERCRYPT_NATIVE_PK_KEY], validate=True)
    msk = base64.b64decode(state[COVERCRYPT_NATIVE_MSK_KEY], validate=True)
    if hashlib.sha256(pk).hexdigest() != manifest['public_key_fingerprint']:
        raise CPABEError('Native CoverCrypt key identity differs from its manifest.')
    batch = getattr(service._lib, 'hybrid_cpabe_covercrypt_add_attributesBuffer_with_mode', None) is not None
    while (step := next_growth(previous, desired, batch=batch)) is not None:
        operation, payload, previous = step
        function = getattr(service._lib, f'hybrid_cpabe_covercrypt_{operation}Buffer_with_mode', None)
        if function is None:
            raise CPABEError('Upgrade the native library to support CoverCrypt catalog growth.')
        byte_pointer = ctypes.POINTER(ctypes.c_ubyte)
        outputs = [byte_pointer(), ctypes.c_size_t(), byte_pointer(), ctypes.c_size_t()]
        if operation == 'add_dimension':
            arguments = [payload['dimension_json'].encode('ascii')]
        elif operation == 'add_attributes':
            arguments = [payload['dimension'].encode('ascii'), canonical_json(payload['attributes']).encode('ascii'), None]
        else:
            arguments = [payload['dimension'].encode('ascii'), payload['attribute'].encode('ascii'), None]
        function.argtypes = [byte_pointer, ctypes.c_size_t] + [ctypes.c_char_p] * len(arguments) + [ctypes.c_int,
                             ctypes.POINTER(byte_pointer), ctypes.POINTER(ctypes.c_size_t),
                             ctypes.POINTER(byte_pointer), ctypes.POINTER(ctypes.c_size_t)]
        function.restype = ctypes.c_int
        master = ctypes.create_string_buffer(msk)
        try:
            result = function(ctypes.cast(master, byte_pointer), len(msk), *arguments, 2,
                              *(ctypes.byref(value) for value in outputs))
            if result != 0:
                raise CPABEError('Native CoverCrypt growth failed; stored keys were preserved.')
            pk = ctypes.string_at(outputs[0], outputs[1].value)
            msk = ctypes.string_at(outputs[2], outputs[3].value)
            if not pk or not msk:
                raise CPABEError('Native CoverCrypt growth returned incomplete keys.')
        finally:
            ctypes.memset(master, 0, len(master))
            for pointer, size in ((outputs[0], outputs[1]), (outputs[2], outputs[3])):
                if pointer:
                    ctypes.memset(pointer, 0, size.value)
                    service._lib.freeBuffer(pointer)
    record = {manifest_key: canonical_json(build_keyset_manifest(COVERCRYPT_NATIVE_KEYSET_ID, 'native', desired,
                                                                hashlib.sha256(pk).hexdigest())),
              COVERCRYPT_NATIVE_PK_KEY: base64.b64encode(pk).decode('ascii'),
              COVERCRYPT_NATIVE_MSK_KEY: base64.b64encode(msk).decode('ascii')}
    if not vault_service.compare_and_put_secrets(state, record):
        raise CPABEError('Native CoverCrypt state changed concurrently; retry the update.')
    return {'enabled': True, 'pending': False, 'message': 'Attribute definitions and values were synchronized with CoverCrypt.'}
