// A $20 budget on the whole subscription, with e-mail alerts at 50% and 80%
// of actual spend and at 100% of forecast spend. A budget only warns; it does
// not stop anything. Deploy it before the sandbox (see README.md).
targetScope = 'subscription'

param amount int = 20
param contactEmail string
@description('First day of the current month, as yyyy-MM-01')
param startDate string

resource budget 'Microsoft.Consumption/budgets@2023-05-01' = {
  name: 'pathsight-sandbox-budget'
  properties: {
    category: 'Cost'
    amount: amount
    timeGrain: 'Monthly'
    timePeriod: { startDate: startDate }
    notifications: {
      actual50: { enabled: true, operator: 'GreaterThanOrEqualTo', threshold: 50, thresholdType: 'Actual', contactEmails: [ contactEmail ] }
      actual80: { enabled: true, operator: 'GreaterThanOrEqualTo', threshold: 80, thresholdType: 'Actual', contactEmails: [ contactEmail ] }
      forecast100: { enabled: true, operator: 'GreaterThanOrEqualTo', threshold: 100, thresholdType: 'Forecasted', contactEmails: [ contactEmail ] }
    }
  }
}
