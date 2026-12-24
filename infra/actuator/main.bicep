// Fleet actuator: one Flex Consumption Function per Microsoft Entra tenant.
// Its system-assigned managed identity is the only principal that changes
// VM power state in the tenant.

@description('Short name for this tenant, used in resource names.')
@minLength(2)
@maxLength(16)
param tenantName string

param location string = resourceGroup().location

@description('Globally unique Function App name.')
param functionAppName string = 'fleet-act-${tenantName}-${take(uniqueString(resourceGroup().id), 6)}'

@description('Actuator configuration (FLEET_ACTUATOR_CONFIG_JSON).')
param actuatorConfig object

@description('Resource groups holding this tenant\'s Spot node VMs: [{subscriptionId, resourceGroup}].')
param vmResourceGroups array

@description('Public IP of the gateway VM; the only caller allowed on the API.')
param gatewayPublicIp string

@description('CIDRs allowed to reach the deployment (SCM) endpoint.')
param deployerSourceCidrs array

@description('private (default): dedicated VNet, VNet integration and Storage private endpoints; works under governance policies that disable Storage public network access. public: Storage reachable over the internet with Entra auth only (no private endpoint cost).')
@allowed([
  'private'
  'public'
])
param networkMode string = 'private'

@description('Storage services exposed through private endpoints in private mode.')
param privateEndpointServices array = [
  'blob'
]

param virtualNetworkAddressPrefix string = '10.78.0.0/24'
param integrationSubnetPrefix string = '10.78.0.0/26'
param privateEndpointSubnetPrefix string = '10.78.0.64/26'

@description('Six-field NCRONTAB schedule of the safety-net reconcile.')
param reconcileSchedule string = '0 */2 * * * *'

@allowed([
  512
  2048
  4096
])
param instanceMemoryMB int = 512

param tags object = {
  project: 'fleet'
  component: 'actuator'
}

var token = toLower(uniqueString(subscription().id, resourceGroup().id, tenantName))
var storageAccountName = 'stfleet${take(token, 16)}'
var deploymentContainerName = 'function-releases'
var stateContainerName = 'actuator-state'
var isPrivate = networkMode == 'private'
var vnetName = 'vnet-fleet-act-${tenantName}'
var integrationSubnetName = 'snet-flex'
var privateEndpointSubnetName = 'snet-private-endpoints'

var storageBlobDataOwner = 'b7e6dc6d-f1e8-4753-8033-0f276bb0955b'
var storageQueueDataContributor = '974c5e8b-45b9-4653-ba55-5f855dd0fb88'
var storageTableDataContributor = '0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3'

resource vnet 'Microsoft.Network/virtualNetworks@2024-05-01' = if (isPrivate) {
  name: vnetName
  location: location
  tags: tags
  properties: {
    addressSpace: {
      addressPrefixes: [
        virtualNetworkAddressPrefix
      ]
    }
    subnets: [
      {
        name: integrationSubnetName
        properties: {
          addressPrefix: integrationSubnetPrefix
          delegations: [
            {
              name: 'flex'
              properties: {
                serviceName: 'Microsoft.App/environments'
              }
            }
          ]
        }
      }
      {
        name: privateEndpointSubnetName
        properties: {
          addressPrefix: privateEndpointSubnetPrefix
          privateEndpointNetworkPolicies: 'Disabled'
        }
      }
    ]
  }
}

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: storageAccountName
  location: location
  tags: tags
  kind: 'StorageV2'
  sku: {
    name: 'Standard_LRS'
  }
  properties: {
    accessTier: 'Hot'
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    defaultToOAuthAuthentication: true
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    publicNetworkAccess: isPrivate ? 'Disabled' : 'Enabled'
    networkAcls: {
      bypass: 'AzureServices'
      // Flex Consumption without VNet integration has no fixed egress IPs,
      // so public mode relies on Entra authorization alone.
      defaultAction: isPrivate ? 'Deny' : 'Allow'
    }
  }
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = {
  parent: storage
  name: 'default'
  properties: {
    deleteRetentionPolicy: {
      enabled: true
      days: 7
    }
  }
}

resource deploymentContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobService
  name: deploymentContainerName
  properties: {
    publicAccess: 'None'
  }
}

resource stateContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobService
  name: stateContainerName
  properties: {
    publicAccess: 'None'
  }
}

resource privateDnsZones 'Microsoft.Network/privateDnsZones@2024-06-01' = [for service in privateEndpointServices: if (isPrivate) {
  name: 'privatelink.${service}.${environment().suffixes.storage}'
  location: 'global'
  tags: tags
}]

resource privateDnsLinks 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = [for (service, i) in privateEndpointServices: if (isPrivate) {
  parent: privateDnsZones[i]
  name: 'link-${service}'
  location: 'global'
  properties: {
    registrationEnabled: false
    virtualNetwork: {
      id: vnet.id
    }
  }
}]

resource privateEndpoints 'Microsoft.Network/privateEndpoints@2024-05-01' = [for service in privateEndpointServices: if (isPrivate) {
  name: 'pe-${storageAccountName}-${service}'
  location: location
  tags: tags
  properties: {
    subnet: {
      id: resourceId('Microsoft.Network/virtualNetworks/subnets', vnetName, privateEndpointSubnetName)
    }
    privateLinkServiceConnections: [
      {
        name: 'psc-${service}'
        properties: {
          privateLinkServiceId: storage.id
          groupIds: [
            service
          ]
        }
      }
    ]
  }
  dependsOn: [
    vnet
  ]
}]

resource privateDnsZoneGroups 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2024-05-01' = [for (service, i) in privateEndpointServices: if (isPrivate) {
  parent: privateEndpoints[i]
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [
      {
        name: service
        properties: {
          privateDnsZoneId: privateDnsZones[i].id
        }
      }
    ]
  }
}]

resource plan 'Microsoft.Web/serverfarms@2024-04-01' = {
  name: 'plan-fleet-act-${tenantName}'
  location: location
  tags: tags
  kind: 'functionapp'
  sku: {
    tier: 'FlexConsumption'
    name: 'FC1'
  }
  properties: {
    reserved: true
  }
}

resource functionApp 'Microsoft.Web/sites@2024-04-01' = {
  name: functionAppName
  location: location
  tags: tags
  kind: 'functionapp,linux'
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    serverFarmId: plan.id
    httpsOnly: true
    virtualNetworkSubnetId: isPrivate ? resourceId('Microsoft.Network/virtualNetworks/subnets', vnetName, integrationSubnetName) : null
    siteConfig: {
      minTlsVersion: '1.2'
      ftpsState: 'Disabled'
      vnetRouteAllEnabled: isPrivate
      ipSecurityRestrictionsDefaultAction: 'Deny'
      ipSecurityRestrictions: [
        {
          name: 'gateway'
          ipAddress: '${gatewayPublicIp}/32'
          action: 'Allow'
          priority: 100
        }
      ]
      scmIpSecurityRestrictionsUseMain: false
      scmIpSecurityRestrictionsDefaultAction: 'Deny'
      scmIpSecurityRestrictions: [for (cidr, i) in deployerSourceCidrs: {
        name: 'deployer-${i}'
        ipAddress: cidr
        action: 'Allow'
        priority: 100 + i
      }]
    }
    functionAppConfig: {
      deployment: {
        storage: {
          type: 'blobContainer'
          value: '${storage.properties.primaryEndpoints.blob}${deploymentContainerName}'
          authentication: {
            type: 'SystemAssignedIdentity'
          }
        }
      }
      scaleAndConcurrency: {
        maximumInstanceCount: 40
        instanceMemoryMB: instanceMemoryMB
      }
      runtime: {
        name: 'python'
        version: '3.12'
      }
    }
  }
  dependsOn: [
    deploymentContainer
    stateContainer
    privateDnsZoneGroups
  ]

  resource appSettings 'config' = {
    name: 'appsettings'
    // The host only uses HTTP and timer triggers, which need Blob alone. In
    // private mode, Queue/Table endpoints are configured only when they have
    // private endpoints, so the host never tries an unreachable service.
    properties: union({
      FUNCTIONS_EXTENSION_VERSION: '~4'
      AzureWebJobsFeatureFlags: 'EnableWorkerIndexing'
      AzureWebJobsStorage__credential: 'managedidentity'
      AzureWebJobsStorage__blobServiceUri: storage.properties.primaryEndpoints.blob
      FLEET_ACTUATOR_CONFIG_JSON: string(actuatorConfig)
      FLEET_STATE_ACCOUNT_URL: storage.properties.primaryEndpoints.blob
      FLEET_STATE_CONTAINER: stateContainerName
      FLEET_STATE_BLOB: 'state.json'
      FLEET_RECONCILE_SCHEDULE: reconcileSchedule
    }, !isPrivate || contains(privateEndpointServices, 'queue') ? {
      AzureWebJobsStorage__queueServiceUri: storage.properties.primaryEndpoints.queue
    } : {}, !isPrivate || contains(privateEndpointServices, 'table') ? {
      AzureWebJobsStorage__tableServiceUri: storage.properties.primaryEndpoints.table
    } : {})
  }
}

resource blobOwner 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(storage.id, functionApp.id, storageBlobDataOwner)
  scope: storage
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataOwner)
    principalId: functionApp.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

resource queueContributor 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(storage.id, functionApp.id, storageQueueDataContributor)
  scope: storage
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageQueueDataContributor)
    principalId: functionApp.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

resource tableContributor 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(storage.id, functionApp.id, storageTableDataContributor)
  scope: storage
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageTableDataContributor)
    principalId: functionApp.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

module vmRoles 'vm-role.bicep' = [for (scope, i) in vmResourceGroups: {
  name: 'fleet-vm-role-${i}'
  scope: resourceGroup(scope.subscriptionId, scope.resourceGroup)
  params: {
    principalId: functionApp.identity.principalId
  }
}]

output functionAppName string = functionApp.name
output functionBaseUrl string = 'https://${functionApp.properties.defaultHostName}/api'
output principalId string = functionApp.identity.principalId
output storageAccountName string = storage.name
output deploymentContainer string = deploymentContainerName
