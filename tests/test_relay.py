"""Tests for shift handover, relay issuance and gate retirement.

Covers both relief modes (pregranted capability and relay-open), the single
swap-connection rule, the minimal successful-entry handover, retirement cutoff
semantics, and the offline signature checks that keep pre-cutoff credentials
verifiable while refusing anything a retired gate tries afterwards.
"""

from __future__ import annotations

import os
import sys
import unittest
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from festival.assertion import LocalProofService
from festival.calendar import Program, Screening
from festival.credential import LocalCredentialIssuer
from festival import crypto
from festival.door import DoorTerminal, TicketView
from festival.relay import (
    ACTIVE,
    PREGRANT,
    RELAY_OPEN,
    RETIRED,
    STOCK,
    AdmissionCredentialService,
    CapabilityCert,
    DeviceManagementService,
    RelayError,
    RotationAuthorization,
    sign_handover_record,
)
from festival.relay_story import run, run_history_scope_variation
from festival.tickets import IssuedTicket, TicketDesk
from festival.wallet import Wallet

DAY = date(2027, 3, 13)
DAY_ISO = DAY.isoformat()
WINDOW_OPEN = f"{DAY_ISO}T18:00:00"
WINDOW_CLOSE = f"{DAY_ISO}T23:59:00"
SWAP_AT = f"{DAY_ISO}T20:30:00"


class RelayWorld:
    """Build the synthetic late-show world used by every test."""

    def __init__(self):
        self.program = Program("late-show-synth-P1", [Screening("Late window", DAY, 12)])
        self.service = LocalProofService("proof-svc-synth-01")
        self.desk = TicketDesk("desk-synth-D1", self.program,
                               {"assertion": self.service.public})
        self.view = TicketView(self.program.program_id, self.program.fingerprint(),
                               0, DAY, 12)
        self.devices = DeviceManagementService("devmgmt-synth-M1")
        self.cred_service = AdmissionCredentialService(self.devices, "credsvc-synth-C1")
        self.old = DoorTerminal("gate-synth-A1", self.view, self.desk.public,
                                {"assertion": self.service.public})
        self.relief = DoorTerminal("gate-synth-B2", self.view, self.desk.public,
                                   {"assertion": self.service.public})
        self.devices.enroll(self.old.terminal_id, self.old.public)
        self.devices.enroll(self.relief.terminal_id, self.relief.public)
        self.devices.assign_batch(self.old.terminal_id, "batch-synth-A1-0001")
        self.devices.assign_batch(self.relief.terminal_id, "batch-synth-B2-0001")

    def ticket(self, tag: str):
        wallet = Wallet(LocalCredentialIssuer(f"issuer-{tag}").mint(date(1998, 6, 20)),
                        "assertion")
        wallet.prefetch_assertion(self.service, self.program.program_id, DAY, 12)
        proofs = {0: wallet.eligibility_for(self.program, 0, service=self.service)}
        sale = self.desk.sell(proofs)
        return IssuedTicket(sale, wallet.binding_key(self.program.program_id), proofs)

    def authorize(self):
        return self.devices.authorize_relief(
            program_id=self.program.program_id, index=0, day=DAY_ISO,
            from_terminal=self.old.terminal_id, to_terminal=self.relief.terminal_id,
            sequence=1, valid_after=f"{DAY_ISO}T20:00:00", valid_before=WINDOW_CLOSE)

    def handover(self):
        return sign_handover_record(
            self.old, self.old.handover_record("handover-synth-H1"))


class DeviceLifecycleTest(unittest.TestCase):
    def setUp(self):
        self.world = RelayWorld()
        self.w = self.world

    def test_enrollment_starts_in_stock_and_requires_capability(self):
        self.assertEqual(self.w.devices.device_state(self.w.relief.terminal_id), STOCK)
        with self.assertRaises(RelayError):
            self.w.relief.issue_relay_credential(
                self.w.cred_service, "n", f"{DAY_ISO}T19:00:00")

    def test_capability_activates_device_and_opens_issuance(self):
        self.w.devices.provision_capability(
            self.w.old.terminal_id, program_id=self.w.program.program_id, index=0,
            day=DAY_ISO, tier=12, generation=1, valid_after=WINDOW_OPEN,
            valid_before=WINDOW_CLOSE, mode=PREGRANT,
            issuing_batch="batch-synth-A1-0001")
        self.assertEqual(self.w.devices.device_state(self.w.old.terminal_id), ACTIVE)
        cred = self.w.old.issue_relay_credential(
            self.w.cred_service, "nonce-1", f"{DAY_ISO}T19:00:00")
        self.assertTrue(cred["credential_id"].startswith("gate-synth-A1"))

    def test_retired_device_cannot_be_provisioned_or_issue(self):
        self.w.devices.retire(self.w.old.terminal_id)
        with self.assertRaises(RelayError):
            self.w.devices.provision_capability(
                self.w.old.terminal_id, program_id=self.w.program.program_id, index=0,
                day=DAY_ISO, tier=12, generation=1, valid_after=WINDOW_OPEN,
                valid_before=WINDOW_CLOSE, mode=PREGRANT)
        with self.assertRaises(RelayError):
            self.w.old.issue_relay_credential(
                self.w.cred_service, "n", f"{DAY_ISO}T19:00:00")

    def test_issuance_refused_outside_capability_window(self):
        self.w.devices.provision_capability(
            self.w.old.terminal_id, program_id=self.w.program.program_id, index=0,
            day=DAY_ISO, tier=12, generation=1,
            valid_after=f"{DAY_ISO}T20:00:00", valid_before=WINDOW_CLOSE, mode=PREGRANT)
        with self.assertRaises(RelayError):
            self.w.old.issue_relay_credential(
                self.w.cred_service, "n", f"{DAY_ISO}T19:59:00")

    def test_unknown_device_is_refused(self):
        ghost = DoorTerminal("gate-unknown", self.w.view, self.w.desk.public)
        with self.assertRaises(RelayError):
            ghost.issue_relay_credential(
                self.w.cred_service, "n", f"{DAY_ISO}T19:00:00")


class HandoverStoryTestBase:
    mode = PREGRANT

    def _complete_swap(self, *, n_sales=1):
        w = self.world
        w.devices.provision_capability(
            w.old.terminal_id, program_id=w.program.program_id, index=0, day=DAY_ISO,
            tier=12, generation=1, valid_after=WINDOW_OPEN, valid_before=WINDOW_CLOSE,
            mode=self.mode, issuing_batch="batch-synth-A1-0001")
        tickets = []
        for i in range(n_sales):
            ticket = w.ticket(f"visitor-{i}")
            res = w.old.admit(ticket.present(0, f"entry-{i}"), f"entry-{i}")
            self.assertTrue(res["accepted"])
            tickets.append(ticket)
        pre_cutoff = w.old.issue_relay_credential(
            w.cred_service, "walkup-pre", f"{DAY_ISO}T19:00:00")
        auth = w.authorize()
        if self.mode == PREGRANT:
            w.devices.provision_capability(
                w.relief.terminal_id, program_id=w.program.program_id, index=0,
                day=DAY_ISO, tier=12, generation=1,
                valid_after=f"{DAY_ISO}T20:00:00", valid_before=WINDOW_CLOSE,
                mode=PREGRANT, issuing_batch="batch-synth-B2-0001")
        record = w.handover()
        confirmation = w.devices.confirm_handover(
            record, auth, mode=self.mode, now=SWAP_AT)
        takeover = w.relief.take_over(confirmation, w.devices)
        return tickets, pre_cutoff, auth, record, confirmation, takeover

    def setUp(self):
        self.world = RelayWorld()

    def test_handover_restores_exactly_the_successful_entries(self):
        tickets, _, _, record, _, takeover = self._complete_swap()
        self.assertEqual(takeover["restored_entries"], 1)
        self.assertEqual(takeover["admitted_count"], 1)
        self.assertEqual(record["entry_count"], 1)
        self.assertTrue(all(e["accepted"] for e in record["entries"]))
        # The handed history is queryable at the relief gate, not just counted.
        observed = [(r["ticket_id"], r["index"], r["seat"])
                    for r in self.world.relief.history()
                    if r["accepted"] and r["kind"] == "entry"]
        expected = [(tickets[0].ticket_id, 0, 1)]
        self.assertEqual(observed, expected)

    def test_donor_is_retired_and_relief_becomes_active(self):
        self._complete_swap()
        self.assertEqual(self.world.devices.device_state(self.world.old.terminal_id), RETIRED)
        self.assertEqual(self.world.devices.device_state(self.world.relief.terminal_id), ACTIVE)

    def test_only_one_swap_connection_per_window(self):
        _, _, auth, record, _, _ = self._complete_swap()
        with self.assertRaises(RelayError):
            self.world.devices.confirm_handover(record, auth, mode=self.mode, now=SWAP_AT)

    def test_donor_application_after_retirement_is_refused(self):
        self._complete_swap()
        with self.assertRaises(RelayError):
            self.world.old.issue_relay_credential(
                self.world.cred_service, "walkup-late", f"{DAY_ISO}T21:00:00")

    def test_pre_cutoff_credential_still_verifies_at_relief(self):
        _, pre_cutoff, _, _, _, _ = self._complete_swap()
        verifier = self.world.cred_service.verifier(self.world.view, SWAP_AT)
        scan = self.world.relief.admit_relay_credential(pre_cutoff, verifier, "walkup-pre")
        self.assertTrue(scan["accepted"])
        self.assertEqual(scan["credential_id"], pre_cutoff["credential_id"])

    def test_original_ticket_replay_is_refused_without_taking_a_seat(self):
        tickets, _, _, _, _, _ = self._complete_swap()
        before = self.world.relief.admitted_count()
        scan = self.world.relief.admit(
            tickets[0].present(0, "entry-again"), "entry-again")
        self.assertFalse(scan["accepted"])
        self.assertIn("already admitted", scan["reason"])
        self.assertEqual(self.world.relief.admitted_count(), before)

    def test_relief_gate_serves_next_visitor_through_its_own_entry(self):
        self._complete_swap()
        cred = self.world.relief.issue_relay_credential(
            self.world.cred_service, "walkup-next", f"{DAY_ISO}T21:05:00")
        scan = self.world.relief.admit_relay_credential(
            cred, self.world.cred_service.verifier(self.world.view, SWAP_AT), "walkup-next")
        self.assertTrue(scan["accepted"])
        self.assertEqual(cred["terminal_id"], self.world.relief.terminal_id)
        # One credential admits at most once.
        again = self.world.relief.admit_relay_credential(
            cred, self.world.cred_service.verifier(self.world.view, SWAP_AT), "walkup-next")
        self.assertFalse(again["accepted"])

    def test_failed_scan_is_not_part_of_handover(self):
        w = self.world
        w.devices.provision_capability(
            w.old.terminal_id, program_id=w.program.program_id, index=0, day=DAY_ISO,
            tier=12, generation=1, valid_after=WINDOW_OPEN, valid_before=WINDOW_CLOSE,
            mode=self.mode)
        good = w.ticket("good")
        self.assertTrue(w.old.admit(good.present(0, "ok"), "ok")["accepted"])
        bad = w.ticket("bad")
        tampered = bad.present(0, "bad")
        tampered["secret"] = "00" * 32
        self.assertFalse(w.old.admit(tampered, "bad")["accepted"])
        auth = w.authorize()
        if self.mode == PREGRANT:
            w.devices.provision_capability(
                w.relief.terminal_id, program_id=w.program.program_id, index=0,
                day=DAY_ISO, tier=12, generation=1,
                valid_after=f"{DAY_ISO}T20:00:00", valid_before=WINDOW_CLOSE, mode=PREGRANT)
        confirmation = w.devices.confirm_handover(w.handover(), auth,
                                                   mode=self.mode, now=SWAP_AT)
        w.relief.take_over(confirmation, w.devices)
        # Only the accepted entry crossed; the failed scan stayed on the donor.
        relief_entries = w.relief.history()
        self.assertEqual(len(relief_entries), 1)
        self.assertTrue(relief_entries[0]["accepted"])
        self.assertEqual(w.relief.admitted_count(), 1)

    def test_tampered_credential_is_rejected_offline(self):
        _, pre_cutoff, _, _, _, _ = self._complete_swap()
        tampered = dict(pre_cutoff)
        tampered["nonce"] = "forged-nonce"
        verifier = self.world.cred_service.verifier(self.world.view, SWAP_AT)
        with self.assertRaises(ValueError):
            verifier(tampered, self.world.view, "walkup-pre")

    def test_credential_for_another_screening_is_rejected(self):
        _, pre_cutoff, _, _, _, _ = self._complete_swap()
        other_view = TicketView("other-program", "fp", 0, DAY, 12)
        verifier = self.world.cred_service.verifier(other_view, SWAP_AT)
        with self.assertRaises(ValueError):
            verifier(pre_cutoff, other_view, "walkup-pre")

    def test_unknown_cert_reference_is_rejected(self):
        self._complete_swap()
        bogus = {
            "credential_id": "gate-x-adm-999999",
            "cert_id": "devmgmt-synth-M1-cert-999999",
            "terminal_id": "gate-x",
            "program_id": self.world.view.program_id,
            "index": 0, "day": DAY_ISO, "tier": 12, "generation": 1,
            "issued_at": SWAP_AT, "nonce": "n",
            "sig": self.world.old.key.sign(crypto.DOMAIN["relay_credential"], {"x": 1}),
        }
        verifier = self.world.cred_service.verifier(self.world.view, SWAP_AT)
        with self.assertRaises(ValueError):
            verifier(bogus, self.world.view, "n")

    def test_retired_gate_forging_a_late_credential_is_rejected(self):
        # The retired gate keeps its own signing key and self-signs a pass after
        # the cutoff, reusing its old cert id.  The registry still carries the
        # cert (so pre-cutoff passes verify), but the late timestamp fails.
        from festival.relay import AdmissionCredential

        _, pre_cutoff, _, _, _, _ = self._complete_swap()
        forged = AdmissionCredential(
            credential_id="gate-synth-A1-adm-000999",
            cert_id=pre_cutoff["cert_id"],
            terminal_id=self.world.old.terminal_id,
            program_id=self.world.view.program_id,
            index=0, day=DAY_ISO, tier=12, generation=1,
            issued_at=f"{DAY_ISO}T22:00:00", nonce="forged-nonce", sig={},
        )
        forged = AdmissionCredential(**{
            **forged.__dict__,
            "sig": self.world.old.key.sign(
                crypto.DOMAIN["relay_credential"], forged.payload()),
        })
        verifier = self.world.cred_service.verifier(self.world.view, SWAP_AT)
        with self.assertRaises(ValueError):
            verifier(forged.to_signed(), self.world.view, "forged-nonce")


class PregrantedRelayTest(HandoverStoryTestBase, unittest.TestCase):
    mode = PREGRANT

    def test_relief_can_mint_fully_offline_within_window(self):
        # The capability is already on the device; the management channel is not
        # needed again before the first post-swap issuance.
        self._complete_swap()
        cred = self.world.relief.issue_relay_credential(
            self.world.cred_service, "offline-mint", f"{DAY_ISO}T21:00:00")
        scan = self.world.relief.admit_relay_credential(
            cred, self.world.cred_service.verifier(self.world.view, SWAP_AT),
            "offline-mint")
        self.assertTrue(scan["accepted"])


class RelayOpenTest(HandoverStoryTestBase, unittest.TestCase):
    mode = RELAY_OPEN

    def test_relief_cannot_mint_before_handover_confirmation(self):
        w = self.world
        w.devices.provision_capability(
            w.old.terminal_id, program_id=w.program.program_id, index=0, day=DAY_ISO,
            tier=12, generation=1, valid_after=WINDOW_OPEN, valid_before=WINDOW_CLOSE,
            mode=RELAY_OPEN)
        self.assertEqual(w.devices.device_state(w.relief.terminal_id), STOCK)
        with self.assertRaises(RelayError):
            w.relief.issue_relay_credential(
                w.cred_service, "early", f"{DAY_ISO}T19:30:00")

    def test_capability_is_minted_at_confirmation(self):
        _, _, _, _, confirmation, _ = self._complete_swap()
        cert_id = confirmation["relief_cert_id"]
        self.assertIn(cert_id, self.world.devices.registry())
        cert = CapabilityCert.from_signed(
            self.world.devices.registry()[cert_id]["cert"])
        self.assertEqual(cert.mode, RELAY_OPEN)
        self.assertEqual(cert.valid_after, SWAP_AT)


class SignatureAndAuthorizationTest(unittest.TestCase):
    def setUp(self):
        self.world = RelayWorld()
        self.w = self.world

    def _active_donor(self):
        self.w.devices.provision_capability(
            self.w.old.terminal_id, program_id=self.w.program.program_id, index=0,
            day=DAY_ISO, tier=12, generation=1, valid_after=WINDOW_OPEN,
            valid_before=WINDOW_CLOSE, mode=PREGRANT)

    def test_rotation_authorization_signature_verifies(self):
        self._active_donor()
        auth = self.w.authorize()
        self.assertTrue(self.w.devices.verify_rotation(auth))
        tampered = RotationAuthorization(
            **{**auth.__dict__, "to_terminal": "gate-intruder"})
        self.assertFalse(self.w.devices.verify_rotation(tampered))

    def test_handover_with_bad_donor_signature_is_refused(self):
        self._active_donor()
        auth = self.w.authorize()
        record = self.w.old.handover_record("handover-synth-H1")
        forged = dict(record)
        forged["record_sig"] = crypto.PrivateKey.generate().sign(
            crypto.DOMAIN["handover_record"], record)
        with self.assertRaises(RelayError):
            self.w.devices.confirm_handover(forged, auth, mode=PREGRANT, now=SWAP_AT)

    def test_handover_outside_window_is_refused(self):
        self._active_donor()
        auth = self.w.authorize()
        with self.assertRaises(RelayError):
            self.w.devices.confirm_handover(
                self.w.handover(), auth, mode=PREGRANT,
                now="2027-03-14T00:30:00")

    def test_confirmation_tampering_is_detected_by_relief(self):
        self._active_donor()
        self.w.devices.provision_capability(
            self.w.relief.terminal_id, program_id=self.w.program.program_id, index=0,
            day=DAY_ISO, tier=12, generation=1,
            valid_after=f"{DAY_ISO}T20:00:00", valid_before=WINDOW_CLOSE, mode=PREGRANT)
        auth = self.w.authorize()
        confirmation = self.w.devices.confirm_handover(
            self.w.handover(), auth, mode=PREGRANT, now=SWAP_AT)
        confirmation["confirmed_at"] = "2027-03-13T22:00:00"
        with self.assertRaises(RelayError):
            self.w.relief.take_over(confirmation, self.w.devices)

    def test_cert_signatures_are_in_registry_and_verify(self):
        self._active_donor()
        registry = self.w.devices.registry()
        self.assertEqual(len(registry), 1)
        for entry in registry.values():
            cert = CapabilityCert.from_signed(entry["cert"])
            self.assertTrue(self.w.devices.verify_cert(cert))

    def test_relief_must_be_named_by_rotation(self):
        self._active_donor()
        stranger = DoorTerminal("gate-stranger", self.w.view, self.w.desk.public)
        self.w.devices.enroll(stranger.terminal_id, stranger.public)
        with self.assertRaises(RelayError):
            self.w.devices.authorize_relief(
                program_id=self.w.program.program_id, index=0, day=DAY_ISO,
                from_terminal=self.w.old.terminal_id,
                to_terminal="gate-not-enrolled", sequence=1,
                valid_after=WINDOW_OPEN, valid_before=WINDOW_CLOSE)


class NarrativeTest(unittest.TestCase):
    def test_story_holds_for_both_relief_modes(self):
        for mode in (PREGRANT, RELAY_OPEN):
            result = run(mode)
            steps = result.steps
            self.assertEqual(steps["states_after_swap"],
                             {"donor": RETIRED, "relief": ACTIVE})
            self.assertTrue(steps["second_swap"]["refused"])
            self.assertTrue(steps["donor_post_retirement"]["refused"])
            self.assertTrue(steps["retired_gate_forgery"]["rejected"])
            self.assertFalse(steps["original_ticket_status"]["accepted"])
            self.assertTrue(steps["pre_cutoff_status"]["accepted"])
            self.assertTrue(steps["next_visitor_status"]["accepted"])
            self.assertFalse(steps["relay_credential_replay"]["accepted"])
            self.assertFalse(steps["handover_scope_before_signing"][
                "contains_failed_attempt"])

    def test_handover_scope_follows_the_business_history(self):
        variation = run_history_scope_variation()
        self.assertTrue(all(variation["scope_follows_history"]))
        scopes = variation["scopes"]
        self.assertEqual([s["handed_entries"] for s in scopes], [1, 3, 0])
        self.assertEqual([s["next_seat"] for s in scopes], [2, 4, 1])


if __name__ == "__main__":
    unittest.main(verbosity=2)
