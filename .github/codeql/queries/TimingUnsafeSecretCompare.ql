/**
 * @name Secret compared in non-constant time
 * @description Comparing a token, password, key, HMAC or expected signature with == or === leaks,
 *              through timing, how many leading characters matched. Use
 *              crypto.timingSafeEqual (or the project's constant-time helpers).
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.9
 * @precision medium
 * @id network-ai/timing-unsafe-secret-compare
 * @tags security
 *       external/cwe/cwe-208
 */

import javascript

/**
 * A name that denotes secret material: a token, password, key or HMAC, or a
 * signature/MAC under an explicit expected/computed/provided name. Digests of
 * public data and fingerprints are not secret and are not matched.
 */
bindingset[name]
predicate secretName(string name) {
  (
    name.regexpMatch("(?i).*(hmac|secret|apikey|api_key|passphrase|password|token)")
    or
    name.regexpMatch("(?i)(expected|computed|provided|given|actual|received|candidate)_?(signature|sig|mac)")
  ) and
  not name.regexpMatch("(?i).*(length|count|type|kind|name|id|ids|alg|algorithm|format|mode|header|prefix|ttl|expiry|expires)")
}

predicate secretOperand(Expr e) {
  secretName(e.(VarAccess).getName())
  or
  secretName(e.(PropAccess).getPropertyName())
}

/** Operands whose value is not secret: literals, undefined, typeof, and lengths. */
predicate publicOperand(Expr e) {
  e instanceof Literal
  or
  e.(VarAccess).getName() = "undefined"
  or
  e instanceof TypeofExpr
  or
  e instanceof TemplateLiteral and not exists(e.(TemplateLiteral).getAnElement().(Expr).(VarAccess))
}

from EqualityTest test, Expr secret
where
  secret = test.getAnOperand().getUnderlyingValue() and
  secretOperand(secret) and
  not publicOperand(test.getAnOperand().getUnderlyingValue()) and
  not test.getFile().getRelativePath().regexpMatch("(^|.*/)(test-[^/]*|examples/.*|node_modules/.*)")
select test, "'" + secret.toString() + "' is compared with " + test.getOperator() + "; use a constant-time comparison."