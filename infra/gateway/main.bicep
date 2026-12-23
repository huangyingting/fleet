// Fleet gateway VM: on-demand (never Spot), the only public entry point.
// Inbound: 443 from the internet; WireGuard (key-authenticated, silent to
// unauthenticated packets); SSH only from operator CIDRs. Everything else is
// denied.

param location string = resourceGroup().location
param name string = 'fleet-gw'

@description('DNS label; the gateway answers on <label>.<region>.cloudapp.azure.com.')
param dnsLabel string

@description('Production: a D-series size. Burstable B2als_v2 suits tests.')
param vmSize string = 'Standard_B2als_v2'
param adminUsername string = 'fleetadmin'

@description('OpenSSH public key for the administrator account.')
param sshPublicKey string

@description('CIDRs allowed to SSH (operators/deployment host).')
param adminSourceCidrs array

@description('Sources allowed to reach WireGuard. Empty means the internet: nodes use default outbound access with changing IPs, and WireGuard ignores packets without a valid key.')
param wireguardSourceIps array = []

param wireguardPort int = 51820
param vnetPrefix string = '10.76.0.0/24'
param osDiskSizeGB int = 32
@description('Azure DDoS IP Protection on the public IP (billed per IP, about US$199 a month): attack-tuned mitigation, telemetry and alerts on top of the free infrastructure protection every public IP has.')
param ddosIpProtection bool = false
@description('Open UDP 443 for HTTP/3 (the gateway needs http3 = true).')
param http3 bool = false

@allowed([
  'StandardSSD_LRS'
  'Premium_LRS'
])
param osDiskType string = 'StandardSSD_LRS'

param tags object = {
  project: 'fleet'
  component: 'gateway'
}

var wireguardSource = empty(wireguardSourceIps) ? {
  sourceAddressPrefix: 'Internet'
} : {
  sourceAddressPrefixes: wireguardSourceIps
}
var http3Rule = http3 ? [
  {
    name: 'allow-http3'
    properties: {
      priority: 101
      direction: 'Inbound'
      access: 'Allow'
      protocol: 'Udp'
      sourceAddressPrefix: 'Internet'
      sourcePortRange: '*'
      destinationAddressPrefix: '*'
      destinationPortRange: '443'
    }
  }
] : []

var wireguardRule = [
  {
    name: 'allow-wireguard'
    properties: union({
      priority: 110
      direction: 'Inbound'
      access: 'Allow'
      protocol: 'Udp'
      sourcePortRange: '*'
      destinationAddressPrefix: '*'
      destinationPortRange: string(wireguardPort)
    }, wireguardSource)
  }
]

resource nsg 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: '${name}-nsg'
  location: location
  tags: tags
  properties: {
    securityRules: concat([
      {
        name: 'allow-https'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: 'Internet'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '443'
        }
      }
      {
        name: 'allow-ssh-from-admins'
        properties: {
          priority: 120
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefixes: adminSourceCidrs
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '22'
        }
      }
      {
        name: 'deny-all-inbound'
        properties: {
          priority: 4096
          direction: 'Inbound'
          access: 'Deny'
          protocol: '*'
          sourceAddressPrefix: '*'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '*'
        }
      }
    ], wireguardRule, http3Rule)
  }
}

resource vnet 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: '${name}-vnet'
  location: location
  tags: tags
  properties: {
    addressSpace: {
      addressPrefixes: [
        vnetPrefix
      ]
    }
    subnets: [
      {
        name: 'gateway'
        properties: {
          addressPrefix: vnetPrefix
          networkSecurityGroup: {
            id: nsg.id
          }
          defaultOutboundAccess: false
        }
      }
    ]
  }
}

resource publicIp 'Microsoft.Network/publicIPAddresses@2024-05-01' = {
  name: '${name}-pip'
  location: location
  tags: tags
  sku: {
    name: 'Standard'
  }
  properties: {
    publicIPAllocationMethod: 'Static'
    publicIPAddressVersion: 'IPv4'
    dnsSettings: {
      domainNameLabel: dnsLabel
    }
    // Only set when enabled (the API refuses ddosSettings otherwise).
    ddosSettings: ddosIpProtection ? {
      protectionMode: 'Enabled'
    } : null
  }
}

resource nic 'Microsoft.Network/networkInterfaces@2024-05-01' = {
  name: '${name}-nic'
  location: location
  tags: tags
  properties: {
    ipConfigurations: [
      {
        name: 'primary'
        properties: {
          subnet: {
            id: vnet.properties.subnets[0].id
          }
          privateIPAllocationMethod: 'Dynamic'
          publicIPAddress: {
            id: publicIp.id
          }
        }
      }
    ]
  }
}

resource vm 'Microsoft.Compute/virtualMachines@2024-07-01' = {
  name: name
  location: location
  tags: tags
  // For managed-identity integrations (Azure OpenAI providers, Content
  // Safety, Azure Monitor export, Redis); it has no roles until granted.
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    hardwareProfile: {
      vmSize: vmSize
    }
    securityProfile: {
      securityType: 'TrustedLaunch'
      uefiSettings: {
        secureBootEnabled: true
        vTpmEnabled: true
      }
    }
    storageProfile: {
      imageReference: {
        publisher: 'Canonical'
        offer: 'ubuntu-24_04-lts'
        sku: 'server'
        version: 'latest'
      }
      osDisk: {
        name: '${name}-osdisk'
        createOption: 'FromImage'
        diskSizeGB: osDiskSizeGB
        managedDisk: {
          storageAccountType: osDiskType
        }
        deleteOption: 'Delete'
      }
    }
    osProfile: {
      computerName: name
      adminUsername: adminUsername
      customData: base64(loadTextContent('cloud-init.yaml'))
      linuxConfiguration: {
        disablePasswordAuthentication: true
        ssh: {
          publicKeys: [
            {
              path: '/home/${adminUsername}/.ssh/authorized_keys'
              keyData: sshPublicKey
            }
          ]
        }
        patchSettings: {
          patchMode: 'AutomaticByPlatform'
          assessmentMode: 'AutomaticByPlatform'
          automaticByPlatformSettings: {
            // Security patches apply automatically; kernel reboots of the
            // single gateway are scheduled by an operator.
            rebootSetting: 'Never'
          }
        }
      }
    }
    networkProfile: {
      networkInterfaces: [
        {
          id: nic.id
        }
      ]
    }
    diagnosticsProfile: {
      bootDiagnostics: {
        enabled: true
      }
    }
  }
}

output publicIp string = publicIp.properties.ipAddress
output fqdn string = publicIp.properties.dnsSettings.fqdn
output adminUsername string = adminUsername
output principalId string = vm.identity.principalId
