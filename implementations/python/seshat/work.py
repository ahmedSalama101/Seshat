"""Work 0.2 money: a price with tax, a capability answer, and a receipt id.

Written from the specification text (SPEC §5.1 tax, §6 C2 capabilities, §12.6 payment receipt) and
the vectors, not from this repository's TypeScript. Amounts are `Decimal` from the wire strings and
nothing else: a float never touches a price, and the rounding rule is applied once, to the figure
the vector pins.
"""
import re

from decimal import Decimal, InvalidOperation, ROUND_HALF_UP

from .wire import canonical, require, sha3, WireError

CENTS = Decimal("0.01")
TREATMENTS = ("inclusive", "exclusive", "none")


# The same two shapes the TypeScript verifier accepts, written here rather than left to `Decimal`.
# `Decimal` takes "-5", "1e5", " 12 " and "1.2345678", so a price this implementation accepted could
# be one the other refused: two verifiers disagreeing about whether an agreement's price is well
# formed is a disagreement about whether the agreement exists.
AMOUNT = re.compile(r"^\d+(?:\.\d{1,6})?$")
TAX_RATE = re.compile(r"^\d{1,3}(?:\.\d{1,4})?$")

# A unit name: a three-letter fiat code (EUR) or a named token (USDC). Case is part of the name, so
# `usdc` is refused rather than folded: a fold would make two different strings the same money in
# some places and not others. Nothing here converts between units - the name is a label, not a rate.
CURRENCY = re.compile(r"^[A-Z][A-Z0-9]{2,11}$")


def is_currency(text):
    """Whether a value names a unit this protocol will compare amounts in."""
    return isinstance(text, str) and CURRENCY.match(text) is not None


def _decimal(text, field, pattern):
    require(isinstance(text, str) and pattern.match(text) is not None, "invalidPrice",
            f"{field} must be a decimal string such as \"1200.00\"")
    try:
        value = Decimal(text)
    except InvalidOperation:
        raise WireError("invalidPrice", f"{field} is not a decimal string")
    require(value.is_finite(), "invalidPrice", f"{field} is not a finite number")
    return value


def _money(value):
    return str(value.quantize(CENTS, rounding=ROUND_HALF_UP))


def price_breakdown(price):
    """Read a price out as net, tax and total. No `tax` member reads as `none`."""
    require(isinstance(price, dict), "invalidPrice", "price must be an object")
    amount = _decimal(price.get("amount"), "amount", AMOUNT)
    tax = price.get("tax")
    if tax is None:
        return dict(treatment="none", rate=None, net=_money(amount), tax=_money(Decimal(0)),
                    total=_money(amount))
    require(isinstance(tax, dict), "invalidPrice", "tax must be an object")
    treatment = tax.get("treatment")
    require(treatment in TREATMENTS, "invalidPrice", "treatment must be inclusive, exclusive or none")
    rate_text = tax.get("rate")
    if treatment == "none":
        require(rate_text is None, "invalidPrice", "a none treatment cannot carry a rate")
        return dict(treatment="none", rate=None, net=_money(amount), tax=_money(Decimal(0)),
                    total=_money(amount))
    require(rate_text is not None, "invalidPrice", "rate is required unless the treatment is none")
    rate = _decimal(rate_text, "rate", TAX_RATE)
    require(rate <= 100, "invalidPrice", "rate cannot exceed 100 percent")
    share = rate / Decimal(100)
    if treatment == "exclusive":
        net = amount
        charge = (amount * share).quantize(CENTS, rounding=ROUND_HALF_UP)
        total = net + charge
    else:
        total = amount
        net = (amount / (1 + share)).quantize(CENTS, rounding=ROUND_HALF_UP)
        charge = total - net
    return dict(treatment=treatment, rate=rate_text, net=_money(net), tax=_money(charge),
                total=_money(total))


def evaluate_capability(capabilities, request):
    """Answer a capability request from the passport's own list.

    Returns `(allowed, reason)`. The request names what it wants, never what it is allowed, so a
    caller cannot raise a limit by asking; a capability with no stated limit cannot answer an
    amount or a count question, and says `no-limit-stated` rather than allowing it.
    """
    require(isinstance(capabilities, list), "invalidCapability", "capabilities must be a list")
    require(isinstance(request, dict) and isinstance(request.get("capability"), str),
            "invalidCapability", "a request names a capability")
    name = request["capability"]
    entry = next((row for row in capabilities
                  if isinstance(row, dict) and row.get("capability") == name), None)
    if entry is None:
        return False, "not-declared"
    limits = entry.get("limits")
    require(limits is None or isinstance(limits, list), "invalidCapability", "limits must be a list")
    limits = limits or []
    for row in limits:
        require(isinstance(row, dict) and row.get("kind") in ("amount", "count"),
                "invalidCapability", "a limit is amount or count")

    def stated(kind):
        return next((row for row in limits if row.get("kind") == kind), None)

    amount = request.get("amount")
    if amount is not None:
        require(isinstance(amount, dict), "invalidCapability", "amount must be an object")
        limit = stated("amount")
        if limit is None:
            return False, "no-limit-stated"
        if amount.get("currency") != limit.get("currency"):
            return False, "amount-currency-mismatch"
        if _decimal(amount.get("value"), "amount", AMOUNT) > _decimal(limit.get("max"), "limit", AMOUNT):
            return False, "amount-exceeds-limit"
    count = request.get("count")
    if count is not None:
        limit = stated("count")
        if limit is None:
            return False, "no-limit-stated"
        require(isinstance(count, int) and not isinstance(count, bool), "invalidCapability",
                "count must be an integer")
        require(isinstance(limit.get("max"), int) and not isinstance(limit.get("max"), bool),
                "invalidCapability", "a count limit's max must be an integer")
        if count > limit["max"]:
            return False, "count-exceeds-limit"
    return True, "allowed"


def receipt_statement_id(statement):
    """`urn:seshat:receipt:` + SHA3-256 of the canonical statement.

    The statement is what every signer signs, so a second signature does not move the id.
    """
    require(isinstance(statement, dict), "invalidReceipt", "a statement is an object")
    return "urn:seshat:receipt:" + sha3(canonical(statement))
