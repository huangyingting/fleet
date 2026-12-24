// WaFi Gateway VM: on-demand (never Spot), the only public entry point.
// Inbound: 443 from the internet; WireGuard (key-authenticated, silent to
// unauthenticated packets); SSH only from operator CIDRs. Everything else is
// denied.

param location string = resourceGroup().location
param name string = 'wafi-gw'

@description('DNS label; the gateway answers on <label>.<region>.cloudapp.azure.com.')
param dnsLabel string

@description('Production: a D-series size. Burstable B2als_v2 suits tests.')
param vmSize string = 'Standard_B2als_v2'
param adminUsername string = 'wafiadmin'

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

@description('Gateway VMs. More than one needs shared state ([security.redis]); see docs/high-availability.md.')
@minValue(1)
@maxValue(10)
param instanceCount int = 1

@description('Availability zones to spread the VMs over (e.g. [\'1\', \'2\', \'3\']); none: regional.')
param zones array = []

@description('none: one public IP per VM (DNS round robin, no extra cost); standard: an Azure Standard Load Balancer in front (billed per rule and data processed).')
@allowed([
  'none'
  'standard'
])
param loadBalancer string = 'none'

@allowed([
  'StandardSSD_LRS'
  'Premium_LRS'
])
param osDiskType string = 'StandardSSD_LRS'

param tags object = {
  project: 'wafi'
  component: 'gateway'
}

// Instance 0 keeps the single gateway's names, so existing deployments
// are unchanged.
var instanceNames = [for i in range(0, instanceCount): i == 0 ? name : '${name}-${i}']
var balanced = loadBalancer == 'standard'
var lbName = '${name}-lb'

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

resource publicIps 'Microsoft.Network/publicIPAddresses@2024-05-01' = [for (instance, i) in instanceNames: {
  name: '${instance}-pip'
  location: location
  tags: tags
  sku: {
    name: 'Standard'
  }
  properties: {
    publicIPAllocationMethod: 'Static'
    publicIPAddressVersion: 'IPv4'
    dnsSettings: {
      // Behind a load balancer the label is the balancer's.
      domainNameLabel: (i == 0 && !balanced) ? dnsLabel : '${dnsLabel}-${i}'
    }
    // Only set when enabled (the API refuses ddosSettings otherwise).
    ddosSettings: ddosIpProtection ? {
      protectionMode: 'Enabled'
    } : null
  }
}]

resource lbIp 'Microsoft.Network/publicIPAddresses@2024-05-01' = if (balanced) {
  name: '${lbName}-pip'
  location: location
  tags: tags
  sku: {
    name: 'Standard'
  }
  zones: empty(zones) ? null : zones
  properties: {
    publicIPAllocationMethod: 'Static'
    publicIPAddressVersion: 'IPv4'
    dnsSettings: {
      domainNameLabel: dnsLabel
    }
    ddosSettings: ddosIpProtection ? {
      protectionMode: 'Enabled'
    } : null
  }
}

var lbRules = concat([
  {
    port: 443
    protocol: 'Tcp'
  }
  {
    port: 80
    protocol: 'Tcp'
  }
], http3 ? [
  {
    port: 443
    protocol: 'Udp'
  }
] : [])

resource lb 'Microsoft.Network/loadBalancers@2024-05-01' = if (balanced) {
  name: lbName
  location: location
  tags: tags
  sku: {
    name: 'Standard'
  }
  properties: {
    frontendIPConfigurations: [
      {
        name: 'frontend'
        properties: {
          publicIPAddress: {
            id: lbIp.id
          }
        }
      }
    ]
    backendAddressPools: [
      {
        name: 'gateways'
      }
    ]
    probes: [
      {
        name: 'https'
        properties: {
          protocol: 'Tcp'
          port: 443
          intervalInSeconds: 5
          numberOfProbes: 2
        }
      }
    ]
    loadBalancingRules: [for rule in lbRules: {
      name: '${toLower(rule.protocol)}-${rule.port}'
      properties: {
        frontendIPConfiguration: {
          id: resourceId('Microsoft.Network/loadBalancers/frontendIPConfigurations', lbName, 'frontend')
        }
        backendAddressPool: {
          id: resourceId('Microsoft.Network/loadBalancers/backendAddressPools', lbName, 'gateways')
        }
        probe: {
          id: resourceId('Microsoft.Network/loadBalancers/probes', lbName, 'https')
        }
        protocol: rule.protocol
        frontendPort: rule.port
        backendPort: rule.port
        idleTimeoutInMinutes: 15
        enableTcpReset: rule.protocol == 'Tcp'
        // The VMs keep their own public IPs for outbound traffic.
        disableOutboundSnat: true
      }
    }]
  }
}

resource nics 'Microsoft.Network/networkInterfaces@2024-05-01' = [for (instance, i) in instanceNames: {
  name: '${instance}-nic'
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
            id: publicIps[i].id
          }
          loadBalancerBackendAddressPools: balanced ? [
            {
              id: resourceId('Microsoft.Network/loadBalancers/backendAddressPools', lbName, 'gateways')
            }
          ] : []
        }
      }
    ]
  }
  dependsOn: [
    lb
  ]
}]

resource vms 'Microsoft.Compute/virtualMachines@2024-07-01' = [for (instance, i) in instanceNames: {
  name: instance
  location: location
  tags: tags
  zones: empty(zones) ? null : [zones[i % length(zones)]]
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
        name: '${instance}-osdisk'
        createOption: 'FromImage'
        diskSizeGB: osDiskSizeGB
        managedDisk: {
          storageAccountType: osDiskType
        }
        deleteOption: 'Delete'
      }
    }
    osProfile: {
      computerName: instance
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
          id: nics[i].id
        }
      ]
    }
    diagnosticsProfile: {
      bootDiagnostics: {
        enabled: true
      }
    }
  }
}]

// The entry point: the load balancer's, or the first VM's.
output publicIp string = balanced ? lbIp!.properties.ipAddress : publicIps[0].properties.ipAddress
output fqdn string = balanced ? lbIp!.properties.dnsSettings.fqdn : publicIps[0].properties.dnsSettings.fqdn
output adminUsername string = adminUsername
output principalId string = vms[0].identity.principalId
output instances array = [for (instance, i) in instanceNames: {
  name: instance
  publicIp: publicIps[i].properties.ipAddress
  fqdn: publicIps[i].properties.dnsSettings.fqdn
  principalId: vms[i].identity.principalId
}]
