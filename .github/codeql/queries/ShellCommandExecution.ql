/**
 * @name Child process started through a shell
 * @description Network-AI starts every child process with an argument vector and
 *              shell: false, so no argument is ever parsed by a shell. exec/execSync
 *              always use a shell, and a truthy shell option re-enables one.
 * @kind problem
 * @problem.severity error
 * @security-severity 8.1
 * @precision high
 * @id network-ai/shell-command-execution
 * @tags security
 *       external/cwe/cwe-78
 */

import javascript

DataFlow::CallNode childProcessCall(string member) {
  result = DataFlow::moduleMember(["child_process", "node:child_process"], member).getACall()
}

from DataFlow::CallNode call, string member, string why
where
  call = childProcessCall(member) and
  not call.getFile().getRelativePath().regexpMatch("(^|.*/)(test-[^/]*|examples/.*|node_modules/.*)") and
  (
    member = ["exec", "execSync"] and why = member + " always runs its command through a shell"
    or
    member = ["spawn", "spawnSync", "execFile", "execFileSync", "fork"] and
    exists(DataFlow::Node opt |
      opt = call.getOptionArgument(_, "shell") and
      not opt.mayHaveBooleanValue(false) and
      not opt.asExpr() instanceof Literal and
      why = member + " is called with a shell option that may be enabled"
      or
      opt = call.getOptionArgument(_, "shell") and
      (opt.mayHaveBooleanValue(true) or opt.getStringValue() != "") and
      why = member + " is called with shell enabled"
    )
  )
select call, why + "; pass an argument vector with shell: false."