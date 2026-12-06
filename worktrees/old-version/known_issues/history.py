"""An ordinary accepted entry remains queryable at its replacement terminal."""
from datetime import date
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from festival.assertion import LocalProofService
from festival.calendar import Program, Screening
from festival.credential import LocalCredentialIssuer
from festival.door import DoorTerminal, TicketView
from festival.tickets import IssuedTicket, TicketDesk
from festival.wallet import Wallet


def check():
    day = date(2027, 3, 13)
    program = Program("matinee-training", [Screening("Afternoon", day, 12)])
    proof_service = LocalProofService()
    trust = {"assertion": proof_service.public}
    desk = TicketDesk("training-desk", program, trust)
    wallet = Wallet(LocalCredentialIssuer().mint(date(1999, 4, 11)), "assertion")
    wallet.prefetch_assertion(proof_service, program.program_id, day, 12)
    proofs = {0: wallet.eligibility_for(program, 0, service=proof_service)}
    sale = desk.sell(proofs)
    ticket = IssuedTicket(sale, wallet.binding_key(program.program_id), proofs)
    view = TicketView(program.program_id, program.fingerprint(), 0, day, 12)
    first = DoorTerminal("gate-morning", view, desk.public, trust)
    nonce = "ordinary-entry"
    result = first.admit(ticket.present(0, nonce), nonce)
    assert result["accepted"], "Control failed: the ordinary ticket was refused."
    records = first.history()
    assert len(records) == 1 and records[0]["accepted"], "Control failed: the original entry is missing."

    replacement = DoorTerminal("gate-relief", view, desk.public, trust)
    replacement.seed_history(records)
    assert replacement.admitted_count() == 1, "Control failed: the seat count was not restored."
    print("Control: ordinary entry recorded and one occupied seat restored.", flush=True)
    observed = [(r["ticket_id"], r["index"], r["seat"]) for r in replacement.history()
                if r["accepted"] and r["kind"] == "entry"]
    expected = [(sale.ticket_id, 0, result["seat"])]
    assert observed == expected, "OLD_HISTORY_MISSING: the accepted entry is absent from the replacement history."


if __name__ == "__main__":
    check()
