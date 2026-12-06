"""Offline demonstration of the late-show gate handover.

Run either relief mode:

    python3 -m festival.relay_demo pregranted
    python3 -m festival.relay_demo relay-open

Everything is synthetic and local: no network, no real gate, standard library
only.  The printout walks through the single swap connection, the donor's
issuance cutoff, and the different verification statuses of the original ticket
and of the retired gate's next application.
"""

from __future__ import annotations

import sys

from .relay import PREGRANT, RELAY_OPEN, RelayError
from .relay_story import run, run_history_scope_variation

_LABELS = {
    PREGRANT: "Path chosen: pregranted short-lived, single-screening capability",
    RELAY_OPEN: "Path chosen: issuance opened by the handover confirmation",
}


def main(mode: str = PREGRANT) -> None:
    print("=" * 72)
    print(_LABELS[mode])
    print("=" * 72)
    result = run(mode)
    s = result.steps

    print("\n1. Rotation (one ordered, single-swap authorization)")
    print(f"   {s['rotation']['authorization_id']}: "
          f"{s['rotation']['from']} -> {s['rotation']['to']}, "
          f"generation {s['rotation']['sequence']}, one_swap={s['rotation']['one_swap']}")

    print("\n2. Minimal handover history (successful entries only)")
    scope = s["handover_scope_before_signing"]
    print(f"   entries handed over : {scope['entry_count']} "
          f"(failed attempt included? {scope['contains_failed_attempt']})")
    print(f"   next seat to assign : {scope['next_seat']}")
    print(f"   takeover            : {s['takeover']}")
    print(f"   device states       : {s['states_after_swap']}")
    print(f"   second swap refused : {s['second_swap']}")

    print("\n3. Issuance cutoff on the retired donor")
    print(f"   post-retirement application: {s['donor_post_retirement']}")
    print(f"   self-signed late pass       : {s['retired_gate_forgery']}")

    print("\n4. Verification statuses at the relief gate")
    print(f"   original ticket replay     : {s['original_ticket_status']}")
    print(f"   donor's pre-cutoff pass    : {s['pre_cutoff_status']}")
    print(f"   next visitor, new pass     : {s['next_visitor_status']}")
    print(f"   replay of the new pass     : {s['relay_credential_replay']}")

    print("\n5. Continuity of the queryable history")
    print(f"   {s['relief_history']}")

    print("\n6. Varying only the business history changes the handover scope")
    for sc in run_history_scope_variation()["scopes"]:
        print(f"   sales={sc['sales']} failures={sc['failures']} -> "
              f"handed_entries={sc['handed_entries']} next_seat={sc['next_seat']} "
              f"all_accepted={sc['all_accepted']}")

    # Explicit guard so the demo fails loudly if any invariant regresses.
    assert s["states_after_swap"]["donor"] == "retired"
    assert s["second_swap"]["refused"]
    assert s["donor_post_retirement"]["refused"]
    assert s["retired_gate_forgery"]["rejected"]
    assert not s["original_ticket_status"]["accepted"]
    assert s["pre_cutoff_status"]["accepted"]
    assert s["next_visitor_status"]["accepted"]
    print("\nAll handover invariants hold.")


if __name__ == "__main__":
    requested = sys.argv[1] if len(sys.argv) > 1 else "pregranted"
    if requested not in (PREGRANT, RELAY_OPEN):
        raise SystemExit(f"unknown mode {requested!r}; choose {PREGRANT!r} or {RELAY_OPEN!r}")
    main(requested)
