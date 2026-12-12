/**
 * @name Security switch read or changed outside its gate
 * @description NETWORK_AI_PQ_LEGACY and ASI_STRICT_MODE weaken or strengthen the
 *              whole process. Each must be read only by the module that owns it, and
 *              library code must never assign them, so no component can quietly
 *              downgrade the posture for everyone else.
 * @kind problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision high
 * @id network-ai/security-switch-outside-gate
 * @tags security
 *       external/cwe/cwe-284
 */

import javascript

/** The module allowed to read each switch. */
string owner(string switch) {
  switch = "NETWORK_AI_PQ_LEGACY" and result = "lib/pq-crypto.ts"
  or
  switch = "ASI_STRICT_MODE" and result = "lib/asi/config.ts"
}

DataFlow::PropRef envSwitch(string switch) {
  result = DataFlow::globalVarRef("process").getAPropertyRead("env").getAPropertyReference(switch) and
  exists(owner(switch))
}

from DataFlow::PropRef ref, string switch, string msg
where
  ref = envSwitch(switch) and
  not ref.getFile().getRelativePath().regexpMatch("(^|.*/)(test-[^/]*|examples/.*|node_modules/.*)") and
  (
    ref instanceof DataFlow::PropWrite and
    msg = "process.env." + switch + " is assigned; library code must not change the security posture."
    or
    ref instanceof DataFlow::PropRead and
    not ref.getFile().getRelativePath() = owner(switch) and
    msg = "process.env." + switch + " is read outside " + concat(owner(switch), " / ") + "; use the gate's exported helper."
  )
select ref, msg