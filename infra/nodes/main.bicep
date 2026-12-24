// A Spot node group: Spot VMs of one tenant in one region.
// Nodes accept no inbound traffic. They reach the internet (and the
// gateway's WireGuard endpoint) through Azure default outbound access, which
// costs nothing and has no inbound path. `publicIp` mode is a fallback that
// gives each node a public IP while the NSG still denies all inbound.

param location string = resourceGroup().location

@description('Group name, e.g. "jpe"; used in resource names.')
param groupName string

@description('Node names; VM names are fleet-<name>.')
param nodeNames array

@description('Spot size; GPU sizes in production. B2ats_v2 is the cheapest simulator.')
param vmSize string = 'Standard_B2ats_v2'
param adminUsername string = 'fleetadmin'

@description('Break-glass key; nodes accept no inbound connections.')
param sshPublicKey string

@description('Rendered cloud-init per node name, base64-encoded (holds WireGuard keys).')
@secure()
param nodeCustomData object

@description('default: Azure default outbound access (free). publicIp: one Standard public IP per node.')
@allowed([
  'default'
  'publicIp'
])
param outboundMode string = 'default'

param vnetPrefix string = '10.79.0.0/24'
param osDiskSizeGB int = 32

param tags object = {
  project: 'fleet'
  component: 'nodes'
}

resource nsg 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: 'fleet-${groupName}-nsg'
  location: location
  tags: tags
  properties: {
    securityRules: [
      {
        // Overrides the default VirtualNetwork/LoadBalancer allows.
        name: 'deny-all-inbound'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Deny'
          protocol: '*'
          sourceAddressPrefix: '*'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '*'
        }
      }
    ]
  }
}

resource nodeIps 'Microsoft.Network/publicIPAddresses@2024-05-01' = [for node in nodeNames: if (outboundMode == 'publicIp') {
  name: 'fleet-${node}-pip'
  location: location
  tags: tags
  sku: {
    name: 'Standard'
  }
  properties: {
    publicIPAllocationMethod: 'Static'
    publicIPAddressVersion: 'IPv4'
  }
}]

resource vnet 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: 'fleet-${groupName}-vnet'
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
        name: 'nodes'
        properties: {
          addressPrefix: vnetPrefix
          networkSecurityGroup: {
            id: nsg.id
          }
          // Explicit: new subnets default to private (no outbound).
          defaultOutboundAccess: outboundMode == 'default'
        }
      }
    ]
  }
}

resource nics 'Microsoft.Network/networkInterfaces@2024-05-01' = [for (node, i) in nodeNames: {
  name: 'fleet-${node}-nic'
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
          publicIPAddress: outboundMode == 'publicIp' ? {
            id: nodeIps[i].id
          } : null
        }
      }
    ]
  }
}]

resource vms 'Microsoft.Compute/virtualMachines@2024-07-01' = [for (node, i) in nodeNames: {
  name: 'fleet-${node}'
  location: location
  tags: union(tags, {
    'fleet-node': node
  })
  properties: {
    priority: 'Spot'
    evictionPolicy: 'Deallocate'
    billingProfile: {
      // Never evict on price; only when Azure needs the capacity back.
      maxPrice: -1
    }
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
        name: 'fleet-${node}-osdisk'
        createOption: 'FromImage'
        diskSizeGB: osDiskSizeGB
        managedDisk: {
          storageAccountType: 'StandardSSD_LRS'
        }
        deleteOption: 'Delete'
      }
    }
    osProfile: {
      computerName: 'fleet-${node}'
      adminUsername: adminUsername
      customData: nodeCustomData[node]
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

output vmNames array = [for (node, i) in nodeNames: vms[i].name]
