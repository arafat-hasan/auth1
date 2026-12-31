// Command zap prepares and judges the ZAP scan of the running stack (TDD-08 §9). scripts/zap.sh
// ("make zap") runs its three commands around ZAP:
//
//   - prepare writes auth1's configuration for the scan, with the key of a service client;
//   - seed registers accounts through the API, and writes a copy of api/openapi.yaml whose examples
//     are live values and the ZAP plan that signs each request in;
//   - check reads the requests ZAP sent, the alerts it raised, its log and auth1's. It fails when an
//     operation of the contract was not reached or not attacked, on every alert from Low upwards that
//     rules.yaml does not name with a reason, on every error auth1 logged or line that is no log
//     record (a panic), and when an active rule did not complete.
//
// The accounts, tokens and keys are test data of a stack that scripts/zap.sh removes again.
package main
