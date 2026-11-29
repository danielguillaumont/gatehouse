// gatehouse -> Microsoft Sentinel: custom table, Logs Ingestion endpoint + DCR, and the
// GH00x analytics rules. Deploy at resource-group scope; see docs/sentinel-setup.md.
//
// Generated inputs (do not edit; run `uv run python -m detections.build_infra`):
//   generated/columns.json  <- detections/schema/GatehouseEvents_CL.json
//   generated/rules.json    <- detections/rules/*.yaml (the rules tested in Kusto)
//   generated/workbook.json <- detections/workbook/workbook.yaml (panels tested in Kusto)

targetScope = 'resourceGroup'

@description('Azure region for all resources.')
param location string = resourceGroup().location

@description('Log Analytics workspace name. Created when createWorkspace is true; otherwise it must already exist in this resource group.')
param workspaceName string

@description('Create the workspace (true) or use an existing one (false).')
param createWorkspace bool = true

@description('Enable Microsoft Sentinel on the workspace (skip if it is already enabled).')
param enableSentinel bool = true

@description('Create the GH00x scheduled analytics rules.')
param deployAnalyticsRules bool = true

@description('Deploy the near-real-time versions of GH001, GH007 and GH008 instead of their scheduled ones (D-065): about a minute plus ingestion from block to alert, instead of up to 15 minutes. Switching it on an existing deployment leaves the other versions in place: delete them in Sentinel > Analytics.')
param nearRealTimeRules bool = true

@description('Create the gatehouse Sentinel workbook.')
param deployWorkbook bool = true

@description('Object id of the identity gatehouse authenticates as (user, service principal or managed identity). It gets Monitoring Metrics Publisher on the DCR. Leave empty to assign it yourself.')
param publisherPrincipalId string = ''

@allowed(['User', 'ServicePrincipal', 'Group'])
param publisherPrincipalType string = 'ServicePrincipal'

@minValue(30)
@maxValue(730)
@description('Interactive retention of GatehouseEvents_CL, in days.')
param retentionInDays int = 90

param namePrefix string = 'gatehouse'

@description('Deploy the control loop: queue, kill/lock playbooks and automation rules (D-055).')
param deployControlLoop bool = false

@description('Object id of the identity `gatehouse listen` runs as. Empty: assign later.')
param listenerPrincipalId string = ''

@allowed(['User', 'ServicePrincipal', 'Group'])
param listenerPrincipalType string = 'User'

@description('Object id of the Azure Security Insights service principal (see docs/sentinel-setup.md).')
param securityInsightsPrincipalId string = ''

var tableName = 'GatehouseEvents_CL'
var streamName = 'Custom-${tableName}'
var columns = loadJsonContent('generated/columns.json')
var rules = loadJsonContent('generated/rules.json')
var nrtRules = loadJsonContent('generated/nrt-rules.json')
var nrtReplaces = map(nrtRules, r => r.replaces)
var scheduledRules = filter(rules, r => !(nearRealTimeRules && contains(nrtReplaces, r.id)))
var workbookData = loadTextContent('generated/workbook.json')
// Built-in role "Monitoring Metrics Publisher": allows uploads through a DCR.
// https://learn.microsoft.com/azure/role-based-access-control/built-in-roles/monitor
var monitoringMetricsPublisher = '3913510d-42f4-4e42-8a64-420c390055eb'

resource newWorkspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' = if (createWorkspace) {
  name: workspaceName
  location: location
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: retentionInDays
  }
}

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
  dependsOn: [newWorkspace]
}

resource table 'Microsoft.OperationalInsights/workspaces/tables@2022-10-01' = {
  parent: workspace
  name: tableName
  properties: {
    plan: 'Analytics'
    retentionInDays: retentionInDays
    schema: {
      name: tableName
      columns: columns
    }
  }
}

resource dce 'Microsoft.Insights/dataCollectionEndpoints@2023-03-11' = {
  name: '${namePrefix}-dce'
  location: location
  properties: {
    networkAcls: { publicNetworkAccess: 'Enabled' }
  }
}

resource dcr 'Microsoft.Insights/dataCollectionRules@2023-03-11' = {
  name: '${namePrefix}-dcr'
  location: location
  properties: {
    dataCollectionEndpointId: dce.id
    streamDeclarations: {
      '${streamName}': { columns: columns }
    }
    destinations: {
      logAnalytics: [
        {
          name: 'workspace'
          workspaceResourceId: workspace.id
        }
      ]
    }
    dataFlows: [
      {
        streams: [streamName]
        destinations: ['workspace']
        // gatehouse already redacts and shapes events; nothing to transform.
        transformKql: 'source'
        outputStream: streamName
      }
    ]
  }
  dependsOn: [table]
}

resource publisher 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!empty(publisherPrincipalId)) {
  name: guid(dcr.id, publisherPrincipalId, monitoringMetricsPublisher)
  scope: dcr
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', monitoringMetricsPublisher)
    principalId: publisherPrincipalId
    principalType: publisherPrincipalType
  }
}

resource sentinel 'Microsoft.SecurityInsights/onboardingStates@2024-03-01' = if (enableSentinel) {
  scope: workspace
  name: 'default'
  properties: {}
}

// Rule ids are the GUIDs in the YAML, so a redeploy updates rules instead of duplicating.
resource analyticsRules 'Microsoft.SecurityInsights/alertRules@2024-03-01' = [
  for rule in (deployAnalyticsRules ? scheduledRules : []): {
    scope: workspace
    name: rule.id
    kind: 'Scheduled'
    properties: rule.properties
    dependsOn: [sentinel, table]
  }
]

// NRT rules exist only in preview API versions (no stable version up to 2025-09-01 has
// the NRT kind; checked in Azure/azure-rest-api-specs on 2026-11-29, D-065).
resource nrtAnalyticsRules 'Microsoft.SecurityInsights/alertRules@2025-10-01-preview' = [
  for rule in (deployAnalyticsRules && nearRealTimeRules ? nrtRules : []): {
    scope: workspace
    name: rule.id
    kind: 'NRT'
    properties: rule.properties
    dependsOn: [sentinel, table]
  }
]

// A shared workbook in the workspace. category 'sentinel' is what the Azure-Sentinel
// solution templates use, so it lists under Sentinel > Workbooks. The name is a GUID
// derived from the workspace, so a redeploy updates the workbook in place.
resource workbook 'Microsoft.Insights/workbooks@2023-06-01' = if (deployWorkbook) {
  name: guid(workspace.id, 'gatehouse-workbook')
  location: location
  kind: 'shared'
  properties: {
    displayName: 'gatehouse - MCP agent tool use'
    category: 'sentinel'
    version: 'Notebook/1.0'
    serializedData: workbookData
    sourceId: workspace.id
  }
  dependsOn: [table]
}

var ruleIds = map(
  concat(scheduledRules, nearRealTimeRules ? nrtRules : []),
  rule => extensionResourceId(workspace.id, 'Microsoft.SecurityInsights/alertRules', rule.id)
)

module control 'control.bicep' = if (deployControlLoop && deployAnalyticsRules) {
  name: '${namePrefix}-control'
  params: {
    location: location
    workspaceName: workspaceName
    namePrefix: namePrefix
    ruleIds: ruleIds
    listenerPrincipalId: listenerPrincipalId
    listenerPrincipalType: listenerPrincipalType
    securityInsightsPrincipalId: securityInsightsPrincipalId
  }
  dependsOn: [analyticsRules, nrtAnalyticsRules]
}

@description('Pass to gatehouse as --sentinel-endpoint / GATEHOUSE_SENTINEL_ENDPOINT.')
output ingestionEndpoint string = dce.properties.logsIngestion.endpoint

@description('Pass to gatehouse as --sentinel-dcr-id / GATEHOUSE_SENTINEL_DCR_ID.')
output dcrImmutableId string = dcr.properties.immutableId

output streamName string = streamName
output workspaceId string = workspace.id

@description('GATEHOUSE_CONTROL_QUEUE_URL for `gatehouse listen` (empty without the control loop).')
output controlQueueUrl string = (deployControlLoop && deployAnalyticsRules) ? control!.outputs.controlQueueUrl : ''
