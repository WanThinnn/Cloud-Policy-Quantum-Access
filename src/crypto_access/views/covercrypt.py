"""Privileged CoverCrypt configuration discovery API."""

from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from ..permissions import IsSuperAdmin
from ..services.covercrypt_config import CoverCryptConfigurationError, build_covercrypt_configuration
from ..services.covercrypt_jobs import job_status, start_job
from ..services.cpabe_service import CPABEError
import requests
from django.views.decorators.csrf import csrf_protect


@api_view(["GET"])
@permission_classes([IsAuthenticated, IsSuperAdmin])
def covercrypt_configuration(request):
    """Return the validated authority configuration to a super administrator only."""
    try:
        configuration = build_covercrypt_configuration()
        return Response(
            {
                **configuration.as_dict(),
            }
        )
    except CoverCryptConfigurationError as exc:
        return Response({"detail": str(exc)}, status=409)


@csrf_protect
@api_view(['GET', 'POST'])
@permission_classes([IsAuthenticated, IsSuperAdmin])
def covercrypt_catalog_sync(request):
    if request.method == 'GET':
        return Response(job_status())
    try:
        return Response(start_job(), status=202)
    except (ValueError, CPABEError, RuntimeError, requests.RequestException):
        # Error bodies can contain native output; never forward them to the UI.
        return Response({'enabled': True, 'pending': True,
                         'message': 'CoverCrypt was not fully updated. Your attribute edits are saved. '
                                    'Check Vault availability, growth permissions, and additive-only changes, then retry.'}, status=409)
