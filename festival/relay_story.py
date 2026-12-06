"""The shift-change narrative, runnable offline under either relief mode.

The scenario (all ids are synthetic):

* one late-show screening with a desk and two gate terminals;
* the original gate completes one legal ticket verification and holds whatever
  walk-up credentials it minted before the cutoff;
* a single rotation names the relief gate and orders the generation;
* the handover record contains *only the successful entries* — failed scans stay
  behind — so varying the business history changes exactly what is handed over;
* the donor is retired at confirmation; its later applications are refused,
  while everything it signed before the cutoff still verifies;
* the relief gate serves the next visitor through the ordinary issuance entry.

Two modes, per the brief:

* :data:`~festival.relay.PREGRANT` — the issuer hands the relief gate a
  short-lived, single-screening, ordered capability ahead of the window;
* :data:`~festival.relay.RELAY_OPEN` — the relief gate gets its capability only
  with the handover confirmation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date

from . import crypto
from .assertion import LocalProofService
from .calendar import Program, Screening
from .credential import LocalCredentialIssuer
from .crypto import DOMAIN
from .door import DoorTerminal, TicketView
from .relay import (
    PREGRANT,
    RELAY_OPEN,
    AdmissionCredentialService,
    DeviceManagementService,
    RelayError,
    sign_handover_record,
)
from .tickets import IssuedTicket, TicketDesk
from .wallet import Wallet


@dataclass
class RelayStoryResult:
    mode: str
    steps: dict = field(default_factory=dict)


def _build_world():
    day = date(2027, 3, 13)
    program = Program("late-show-synth-P1", [Screening("Late window", day, 12)])
    service = LocalProofService("proof-svc-synth-01")
    desk = TicketDesk("desk-synth-D1", program, {"assertion": service.public})
    view = TicketView(program.program_id, program.fingerprint(), 0, day, 12)
    dms = DeviceManagementService("devmgmt-synth-M1")
    credential_service = AdmissionCredentialService(dms, "credsvc-synth-C1")

    old = DoorTerminal("gate-synth-A1", view, desk.public, {"assertion": service.public})
    relief = DoorTerminal("gate-synth-B2", view, desk.public, {"assertion": service.public})
    dms.enroll(old.terminal_id, old.public)
    dms.enroll(relief.terminal_id, relief.public)
    dms.assign_batch(old.terminal_id, "batch-synth-A1-0001")
    dms.assign_batch(relief.terminal_id, "batch-synth-B2-0001")

    def buy_ticket(seed: str, dob=date(1998, 6, 20)):
        wallet = Wallet(LocalCredentialIssuer(f"issuer-{seed}").mint(dob), "assertion")
        wallet.prefetch_assertion(service, program.program_id, day, 12)
        proofs = {0: wallet.eligibility_for(program, 0, service=service)}
        sale = desk.sell(proofs)
        return IssuedTicket(sale, wallet.binding_key(program.program_id), proofs), wallet

    return day, program, desk, view, service, dms, credential_service, old, relief, buy_ticket


def run(mode: str = PREGRANT) -> RelayStoryResult:
    day, program, desk, view, service, dms, credential_service, old, relief, buy_ticket = _build_world()
    result = RelayStoryResult(mode=mode)
    steps = result.steps
    day_iso = day.isoformat()
    window_open, window_close = f"{day_iso}T18:00:00", f"{day_iso}T23:59:00"
    swap_at = f"{day_iso}T20:30:00"

    # -- donor capability (the original issuance entry) ------------------ #
    donor_cert = dms.provision_capability(
        old.terminal_id, program_id=program.program_id, index=0, day=day_iso,
        tier=12, generation=1, valid_after=window_open, valid_before=window_close,
        mode=mode, issuing_batch="batch-synth-A1-0001",
    )
    steps["donor_cert"] = {
        "cert_id": donor_cert.cert_id,
        "generation": donor_cert.generation,
        "mode": donor_cert.mode,
        "window": [donor_cert.valid_after, donor_cert.valid_before],
    }

    # -- one completed, legal verification that must survive the swap --- #
    ticket1, wallet1 = buy_ticket("visitor-1")
    entry1 = old.admit(ticket1.present(0, "nonce-synth-entry-1"), "nonce-synth-entry-1")
    assert entry1["accepted"]
    steps["completed_verification"] = {
        "ticket_id": ticket1.ticket_id,
        "seat": entry1["seat"],
        "terminal": old.terminal_id,
    }

    # -- a rejected attempt: recorded locally, never handed over -------- #
    ticket2, _ = buy_ticket("visitor-2")
    bad_presentation = ticket2.present(0, "nonce-synth-bad")
    bad_presentation["secret"] = "00" * 32  # wrong revealed secret
    rejected = old.admit(bad_presentation, "nonce-synth-bad")
    assert not rejected["accepted"]
    steps["failed_attempt"] = {"accepted": rejected["accepted"], "reason": rejected["reason"]}

    # -- the donor mints one walk-up credential before the cutoff -------- #
    pre_cutoff_cred = old.issue_relay_credential(
        credential_service, "nonce-synth-walkup-1", f"{day_iso}T19:00:00")
    steps["pre_cutoff_credential"] = {
        "credential_id": pre_cutoff_cred["credential_id"],
        "cert_id": pre_cutoff_cred["cert_id"],
        "generation": pre_cutoff_cred["generation"],
        "issued_at": pre_cutoff_cred["issued_at"],
        "terminal": pre_cutoff_cred["terminal_id"],
    }

    # -- rotation: exactly one relief device, ordered generation --------- #
    auth = dms.authorize_relief(
        program_id=program.program_id, index=0, day=day_iso,
        from_terminal=old.terminal_id, to_terminal=relief.terminal_id,
        sequence=1, valid_after=f"{day_iso}T20:00:00", valid_before=window_close,
    )
    steps["rotation"] = {
        "authorization_id": auth.authorization_id,
        "from": auth.from_terminal,
        "to": auth.to_terminal,
        "sequence": auth.sequence,
        "one_swap": auth.one_swap,
    }

    # -- how the relief issuance entry is opened ------------------------- #
    if mode == PREGRANT:
        # Signed ahead of time: short-lived, single screening, generation order.
        relief_cert = dms.provision_capability(
            relief.terminal_id, program_id=program.program_id, index=0, day=day_iso,
            tier=12, generation=1, valid_after=f"{day_iso}T20:00:00",
            valid_before=window_close, mode=PREGRANT,
            issuing_batch="batch-synth-B2-0001",
        )
        steps["relief_entry"] = {
            "opened": "before the window (pregranted capability)",
            "cert_id": relief_cert.cert_id,
        }
    else:
        # The relief gate holds no capability yet: prove it cannot mint.
        try:
            relief.issue_relay_credential(
                credential_service, "nonce-synth-early", f"{day_iso}T19:30:00")
            raise AssertionError("relay-open gate minted before handover")
        except RelayError as exc:
            steps["relief_entry"] = {
                "opened": "on handover confirmation only",
                "refused_before_swap": str(exc),
            }

    # -- the minimal handover: successful entries only ------------------- #
    record = old.handover_record("handover-synth-H1")
    steps["handover_scope_before_signing"] = {
        "entry_count": record["entry_count"],
        "next_seat": record["next_seat"],
        "ticket_ids": [e["ticket_id"] for e in record["entries"]],
        "contains_failed_attempt": any(not e["accepted"] for e in record["entries"]),
    }
    signed_record = sign_handover_record(old, record)

    # -- one swap connection: confirm and retire the donor --------------- #
    confirmation = dms.confirm_handover(signed_record, auth, mode=mode, now=swap_at)
    takeover = relief.take_over(confirmation, dms)
    steps["takeover"] = takeover
    steps["states_after_swap"] = {
        "donor": dms.device_state(old.terminal_id),
        "relief": dms.device_state(relief.terminal_id),
    }

    # A second swap for the same window must be refused.
    try:
        dms.confirm_handover(signed_record, auth, mode=mode, now=swap_at)
        steps["second_swap"] = {"refused": False}
    except RelayError as exc:
        steps["second_swap"] = {"refused": True, "reason": str(exc)}

    # -- cutoff semantics on the donor ----------------------------------- #
    try:
        old.issue_relay_credential(
            credential_service, "nonce-synth-walkup-2", f"{day_iso}T21:00:00")
        steps["donor_post_retirement"] = {"refused": False}
    except RelayError as exc:
        steps["donor_post_retirement"] = {"refused": True, "reason": str(exc)}

    # A retired gate that kept its key and self-signs a late pass is caught
    # offline by the registry's recorded retirement cutoff.
    from .relay import AdmissionCredential
    forged = AdmissionCredential(
        credential_id=f"{old.terminal_id}-adm-000999",
        cert_id=pre_cutoff_cred["cert_id"],
        terminal_id=old.terminal_id,
        program_id=view.program_id, index=0, day=day_iso, tier=12, generation=1,
        issued_at=f"{day_iso}T22:00:00", nonce="nonce-synth-forged", sig={},
    )
    forged = AdmissionCredential(**{**forged.__dict__, "sig": old.key.sign(
        DOMAIN["relay_credential"], forged.payload())})
    try:
        credential_service.verifier(view, swap_at)(forged.to_signed(), view,
                                                    "nonce-synth-forged")
        steps["retired_gate_forgery"] = {"rejected": False}
    except ValueError as exc:
        steps["retired_gate_forgery"] = {"rejected": True, "reason": str(exc)}

    # -- verification statuses at the relief gate ------------------------ #
    verifier = credential_service.verifier(view, swap_at)

    # 1. the original ticket's already-consumed stub: refused as replay, no seat.
    original_replay = relief.admit(
        ticket1.present(0, "nonce-synth-entry-2"), "nonce-synth-entry-2")
    steps["original_ticket_status"] = {
        "accepted": original_replay["accepted"],
        "reason": original_replay["reason"],
        "seat": original_replay.get("already_seat"),
    }

    # 2. the donor's pre-cutoff walk-up credential: still verifiable.
    old_cred_scan = relief.admit_relay_credential(
        pre_cutoff_cred, verifier, "nonce-synth-walkup-1")
    steps["pre_cutoff_status"] = {
        "accepted": old_cred_scan["accepted"],
        "seat": old_cred_scan.get("seat"),
        "credential_id": old_cred_scan.get("credential_id"),
    }

    # 3. the next visitor is served by the relief gate through its own entry.
    new_cred = relief.issue_relay_credential(
        credential_service, "nonce-synth-walkup-3", f"{day_iso}T21:05:00")
    new_cred_scan = relief.admit_relay_credential(
        new_cred, credential_service.verifier(view, swap_at), "nonce-synth-walkup-3")
    steps["next_visitor_status"] = {
        "accepted": new_cred_scan["accepted"],
        "seat": new_cred_scan.get("seat"),
        "credential_id": new_cred_scan.get("credential_id"),
        "terminal": new_cred["terminal_id"],
    }

    # Replaying that credential consumes no second seat.
    replay_cred = relief.admit_relay_credential(
        new_cred, credential_service.verifier(view, swap_at), "nonce-synth-walkup-3")
    steps["relay_credential_replay"] = {
        "accepted": replay_cred["accepted"],
        "reason": replay_cred["reason"],
    }

    # -- history continuity at the relief gate --------------------------- #
    steps["relief_history"] = {
        "total_entries": len([r for r in relief.history() if r["kind"] == "entry"]),
        "accepted_entries": len([
            r for r in relief.history()
            if r["kind"] == "entry" and r["accepted"]
        ]),
        "failed_attempts_present": any(
            not r["accepted"] for r in relief.history() if r["kind"] == "entry"),
        "admitted_count": relief.admitted_count(),
    }
    return result


def run_history_scope_variation() -> dict:
    """Only the business history changes; the handover scope must follow it."""
    day, program, desk, view, service, dms, credential_service, old, relief, buy_ticket = _build_world()
    day_iso = day.isoformat()
    dms.provision_capability(
        old.terminal_id, program_id=program.program_id, index=0, day=day_iso,
        tier=12, generation=1, valid_after=f"{day_iso}T18:00:00",
        valid_before=f"{day_iso}T23:59:00", mode=PREGRANT,
        issuing_batch="batch-synth-A1-0001",
    )

    def scope_with(n_sales: int, n_failures: int) -> dict:
        gate = DoorTerminal(f"gate-synth-scope-{n_sales}-{n_failures}", view,
                            desk.public, {"assertion": service.public})
        for i in range(n_sales):
            ticket, _ = buy_ticket(f"scope-ok-{n_sales}-{i}")
            assert gate.admit(ticket.present(0, f"ok-{i}"), f"ok-{i}")["accepted"]
        for i in range(n_failures):
            ticket, _ = buy_ticket(f"scope-bad-{n_failures}-{i}")
            bad = ticket.present(0, f"bad-{i}")
            bad["secret"] = "00" * 32
            assert not gate.admit(bad, f"bad-{i}")["accepted"]
        record = gate.handover_record(f"handover-scope-{n_sales}-{n_failures}")
        return {
            "sales": n_sales,
            "failures": n_failures,
            "handed_entries": record["entry_count"],
            "next_seat": record["next_seat"],
            "all_accepted": all(e["accepted"] for e in record["entries"]),
        }

    scopes = [scope_with(1, 1), scope_with(3, 2), scope_with(0, 2)]
    return {
        "scopes": scopes,
        "scope_follows_history": [
            s["handed_entries"] == s["sales"] and s["all_accepted"] for s in scopes
        ],
    }
