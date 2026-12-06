"""
Admin URLs for ABAC attribute and policy management
"""

from django.urls import path, include
from rest_framework.routers import DefaultRouter
from ..views import attributes, policy, users, base, ai_assistant, covercrypt

# Create router for ViewSets
router = DefaultRouter()
router.register(r'user-types', attributes.UserTypeViewSet, basename='user-types')
router.register(r'attributes', attributes.AttributeDefinitionViewSet, basename='attributes')
router.register(r'policies', policy.AccessPolicyViewSet, basename='policies')
router.register(r'users', users.UserManagementViewSet, basename='users')

# Audit routers
from ..views.audit import AccessLogViewSet, KeyRevocationViewSet
router.register(r'audit-logs', AccessLogViewSet, basename='audit-logs')
router.register(r'key-revocations', KeyRevocationViewSet, basename='key-revocations')

urlpatterns = [
    # ViewSet routes
    path('', include(router.urls)),
    
    # Dashboard Stats
    path('dashboard-stats/', base.dashboard_stats, name='dashboard_stats'),
    
    # AI Assistant
    path('ai/status/', ai_assistant.ai_status, name='ai_status'),
    path('ai/generate-policy/', ai_assistant.generate_policy, name='ai_generate_policy'),

    # CoverCrypt authority discovery; strictly limited to super administrators.
    path('covercrypt/configuration/', covercrypt.covercrypt_configuration, name='covercrypt_configuration'),
    path('covercrypt/catalog-sync/', covercrypt.covercrypt_catalog_sync, name='covercrypt_catalog_sync'),
    
    # User attributes management
    path('users/<int:user_id>/attributes/', attributes.list_user_attributes, name='list_user_attributes'),
    path('users/<int:user_id>/attributes/assign/', attributes.assign_user_attribute, name='assign_user_attribute'),
    path('users/<int:user_id>/attributes/bulk/', attributes.bulk_assign_user_attributes, name='bulk_assign_user_attributes'),
    path('users/<int:user_id>/attributes/<int:attribute_id>/', attributes.delete_user_attribute, name='delete_user_attribute'),
    
    # List users with attributes
    path('users-with-attributes/', attributes.list_users_with_attributes, name='list_users_with_attributes'),
    
    # Policy builder attributes (dynamic from database)
    path('policy-builder-attributes/', attributes.get_policy_builder_attributes, name='policy_builder_attributes'),
    
    # Template pages (HTML)
    path('pages/user-types/', attributes.user_types_page, name='user_types_page'),
    path('pages/attributes/', attributes.attributes_page, name='attributes_page'),
    path('pages/user-attributes/', attributes.user_attributes_page, name='user_attributes_page'),
    path('pages/policies/', policy.policies_page, name='policies_page'),
    path('pages/users/', users.users_page, name='users_page'),
]
