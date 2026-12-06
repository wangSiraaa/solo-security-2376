"""Shift handover, relay issuance and gate retirement (all offline).

Three independent roles share the screening but hold different keys:

* the **gate terminal** (:class:`~festival.door.DoorTerminal`) verifies desk
  tickets and, while authorised, mints walk-up admission credentials;
* the :class:`DeviceManagementService` owns the device lifecycle
  (stock -> active -> retired), the *rotation authorization* that names the
  relief device for one screening window, and the signed *capability
  certificates* that open a screening's issuance entry;
* the :class:`AdmissionCredentialService` is the issuance gatekeeper: a
  credential leaves a terminal only when the device service says that terminal
  holds a current, in-generation capability for exactly this screening.

Two ways of opening the relief terminal are modelled (the brief allows either):

``PREGRANT``
    The issuer signs a **short-lived, single-screening, ordered** capability for
    the relief device before the window.  The old gate may keep issuing until
    the handover is confirmed; the relief gate can already mint while fully
    offline, but only inside the capability's validity window and generation.

``RELAY_OPEN``
    The relief device holds no capability up front.  It receives the signed
    handover confirmation (which carries the minimal successful-entry history);
    only then does the device service open its issuance capability.  If the
    management channel never reaches it, it cannot mint at all.

In both modes the late-show window allows **exactly one** swap connection: a
second handover confirmation for the same window is refused.  Retirement stops
new issuance but never invalidates credentials minted before the cutoff — their
certificates stay in the offline registry and still verify.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import crypto
from .crypto import DOMAIN

# Device lifecycle.
STOCK = "stock"
ACTIVE = "active"
RETIRED = "retired"
STATES = (STOCK, ACTIVE, RETIRED)

# How the relief terminal's issuance entry is opened.
PREGRANT = "pregranted"
RELAY_OPEN = "relay-open"
RELIEF_MODES = (PREGRANT, RELAY_OPEN)


class RelayError(Exception):
    """A device-management or issuance rule refused the request."""


# --------------------------------------------------------------------------- #
# Signed objects
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class RotationAuthorization:
    """Names the one relief device allowed to take a screening window."""

    authorization_id: str
    program_id: str
    index: int
    day: str
    from_terminal: str
    to_terminal: str
    sequence: int                 # ordered generation of the rotation
    valid_after: str
    valid_before: str
    one_swap: bool
    sig: dict

    def payload(self) -> dict:
        return {
            "authorization_id": self.authorization_id,
            "program_id": self.program_id,
            "index": self.index,
            "day": self.day,
            "from_terminal": self.from_terminal,
            "to_terminal": self.to_terminal,
            "sequence": self.sequence,
            "valid_after": self.valid_after,
            "valid_before": self.valid_before,
            "one_swap": self.one_swap,
        }

    def to_signed(self) -> dict:
        out = self.payload()
        out["sig"] = self.sig
        return out

    @classmethod
    def from_signed(cls, data: dict) -> "RotationAuthorization":
        return cls(
            authorization_id=data["authorization_id"],
            program_id=data["program_id"],
            index=data["index"],
            day=data["day"],
            from_terminal=data["from_terminal"],
            to_terminal=data["to_terminal"],
            sequence=data["sequence"],
            valid_after=data["valid_after"],
            valid_before=data["valid_before"],
            one_swap=data["one_swap"],
            sig=data["sig"],
        )


@dataclass(frozen=True)
class CapabilityCert:
    """The one object that opens the issuance entry for a screening."""

    cert_id: str
    terminal_id: str
    program_id: str
    index: int
    day: str
    tier: int
    generation: int
    valid_after: str
    valid_before: str
    mode: str
    issuing_batch: str
    sig: dict

    def payload(self) -> dict:
        return {
            "cert_id": self.cert_id,
            "terminal_id": self.terminal_id,
            "program_id": self.program_id,
            "index": self.index,
            "day": self.day,
            "tier": self.tier,
            "generation": self.generation,
            "valid_after": self.valid_after,
            "valid_before": self.valid_before,
            "mode": self.mode,
            "issuing_batch": self.issuing_batch,
        }

    def to_signed(self) -> dict:
        out = self.payload()
        out["sig"] = self.sig
        return out

    @classmethod
    def from_signed(cls, data: dict) -> "CapabilityCert":
        return cls(
            cert_id=data["cert_id"],
            terminal_id=data["terminal_id"],
            program_id=data["program_id"],
            index=data["index"],
            day=data["day"],
            tier=data["tier"],
            generation=data["generation"],
            valid_after=data["valid_after"],
            valid_before=data["valid_before"],
            mode=data["mode"],
            issuing_batch=data["issuing_batch"],
            sig=data["sig"],
        )


@dataclass(frozen=True)
class AdmissionCredential:
    """A walk-up pass minted by an authorised gate for one visitor."""

    credential_id: str
    cert_id: str
    terminal_id: str
    program_id: str
    index: int
    day: str
    tier: int
    generation: int
    issued_at: str
    nonce: str
    sig: dict

    def payload(self) -> dict:
        return {
            "credential_id": self.credential_id,
            "cert_id": self.cert_id,
            "terminal_id": self.terminal_id,
            "program_id": self.program_id,
            "index": self.index,
            "day": self.day,
            "tier": self.tier,
            "generation": self.generation,
            "issued_at": self.issued_at,
            "nonce": self.nonce,
        }

    def to_signed(self) -> dict:
        out = self.payload()
        out["sig"] = self.sig
        return out

    @classmethod
    def from_signed(cls, data: dict) -> "AdmissionCredential":
        return cls(
            credential_id=data["credential_id"],
            cert_id=data["cert_id"],
            terminal_id=data["terminal_id"],
            program_id=data["program_id"],
            index=data["index"],
            day=data["day"],
            tier=data["tier"],
            generation=data["generation"],
            issued_at=data["issued_at"],
            nonce=data["nonce"],
            sig=data["sig"],
        )


# --------------------------------------------------------------------------- #
# Internal device bookkeeping
# --------------------------------------------------------------------------- #
@dataclass
class _Device:
    terminal_id: str
    public: crypto.PublicKey
    state: str = STOCK
    issuing_batch: str | None = None
    certs: dict[str, CapabilityCert] = None  # cert_id -> cert
    retired_at: str | None = None            # issuance cutoff once retired

    def __post_init__(self):
        if self.certs is None:
            self.certs = {}

    def cert_for(self, program_id: str, index: int, day: str) -> CapabilityCert | None:
        for cert in self.certs.values():
            if (cert.program_id, cert.index, cert.day) == (program_id, index, day):
                return cert
        return None


# --------------------------------------------------------------------------- #
# Device management service
# --------------------------------------------------------------------------- #
class DeviceManagementService:
    """Owns enrollment, rotation authorization, capability certs and retirement."""

    def __init__(self, service_id: str = "device-mgmt-synth-01"):
        self.service_id = service_id
        self.key = crypto.PrivateKey.generate()
        self.public = self.key.public
        self._devices: dict[str, _Device] = {}
        self._rotations: dict[str, RotationAuthorization] = {}
        # One swap per window: (program, index, day) -> handover_id already taken.
        self._swapped_windows: set[tuple[str, int, str]] = set()
        self._cert_seq = 0
        self._auth_seq = 0

    # -- enrollment ------------------------------------------------------ #
    def enroll(self, terminal_id: str, public: crypto.PublicKey) -> None:
        if terminal_id in self._devices:
            raise RelayError(f"device {terminal_id} already enrolled")
        self._devices[terminal_id] = _Device(terminal_id, public)

    def device_state(self, terminal_id: str) -> str:
        return self._require(terminal_id).state

    def _require(self, terminal_id: str) -> _Device:
        try:
            return self._devices[terminal_id]
        except KeyError:
            raise RelayError(f"unknown device {terminal_id}") from None

    def assign_batch(self, terminal_id: str, issuing_batch: str) -> None:
        """Record which local ticket batch this device drew."""
        self._require(terminal_id).issuing_batch = issuing_batch

    # -- capability certificates ---------------------------------------- #
    def provision_capability(self, terminal_id: str, *, program_id: str, index: int,
                             day: str, tier: int, generation: int,
                             valid_after: str, valid_before: str, mode: str,
                             issuing_batch: str | None = None) -> CapabilityCert:
        """Hand a device the signed capability that opens one screening's entry."""
        if mode not in RELIEF_MODES:
            raise RelayError(f"unknown relief mode {mode!r}")
        device = self._require(terminal_id)
        if device.state == RETIRED:
            raise RelayError(f"device {terminal_id} is retired and cannot be provisioned")
        device.state = ACTIVE
        if issuing_batch is not None:
            device.issuing_batch = issuing_batch
        self._cert_seq += 1
        cert = CapabilityCert(
            cert_id=f"{self.service_id}-cert-{self._cert_seq:06d}",
            terminal_id=terminal_id,
            program_id=program_id,
            index=index,
            day=day,
            tier=tier,
            generation=generation,
            valid_after=valid_after,
            valid_before=valid_before,
            mode=mode,
            issuing_batch=device.issuing_batch or "batch-unassigned",
            sig={},
        )
        cert = CapabilityCert(**{**cert.__dict__, "sig": self.key.sign(
            DOMAIN["capability_cert"], cert.payload())})
        device.certs[cert.cert_id] = cert
        return cert

    def verify_cert(self, cert: CapabilityCert) -> bool:
        return crypto.verify(self.public, DOMAIN["capability_cert"],
                             cert.payload(), cert.sig)

    def registry(self) -> dict[str, dict]:
        """Offline copy verifiers need: every cert ever issued plus device pubs.

        Retirement never deletes a cert, which is why pre-cutoff credentials
        remain verifiable after the issuing gate is retired.
        """
        out = {}
        for device in self._devices.values():
            for cert in device.certs.values():
                out[cert.cert_id] = {
                    "cert": cert.to_signed(),
                    "terminal_id": device.terminal_id,
                    "terminal_pub": device.public.hex,
                    "device_state": device.state,
                    "retired_at": device.retired_at,
                }
        return out

    # -- rotation authorization ----------------------------------------- #
    def authorize_relief(self, *, program_id: str, index: int, day: str,
                         from_terminal: str, to_terminal: str, sequence: int,
                         valid_after: str, valid_before: str) -> RotationAuthorization:
        """Pre-authorize the single relief device for one screening window."""
        donor = self._require(from_terminal)
        relief = self._require(to_terminal)
        if donor.state != ACTIVE:
            raise RelayError(
                f"relief donor {from_terminal} must be active, is {donor.state}")
        if relief.state == RETIRED:
            raise RelayError(f"relief device {to_terminal} is retired")
        self._auth_seq += 1
        auth = RotationAuthorization(
            authorization_id=f"{self.service_id}-rot-{self._auth_seq:06d}",
            program_id=program_id,
            index=index,
            day=day,
            from_terminal=from_terminal,
            to_terminal=to_terminal,
            sequence=sequence,
            valid_after=valid_after,
            valid_before=valid_before,
            one_swap=True,
            sig={},
        )
        auth = RotationAuthorization(**{**auth.__dict__, "sig": self.key.sign(
            DOMAIN["rotation_auth"], auth.payload())})
        self._rotations[auth.authorization_id] = auth
        return auth

    def verify_rotation(self, auth: RotationAuthorization) -> bool:
        stored = self._rotations.get(auth.authorization_id)
        if stored is None or stored.to_signed() != auth.to_signed():
            return False
        return crypto.verify(self.public, DOMAIN["rotation_auth"],
                             auth.payload(), auth.sig)

    # -- handover confirmation (the one swap connection) ---------------- #
    def confirm_handover(self, signed_record: dict, auth: RotationAuthorization, *,
                         mode: str, now: str,
                         relief_valid_before: str | None = None) -> dict:
        """Validate the handover and execute the single allowed swap.

        Returns a service-signed confirmation envelope the relief terminal can
        verify offline.  In ``RELAY_OPEN`` mode the relief capability is minted
        here; in ``PREGRANT`` mode it was provisioned beforehand.
        """
        if not self.verify_rotation(auth):
            raise RelayError("rotation authorization is unknown or tampered")
        donor = self._require(auth.from_terminal)
        relief = self._require(auth.to_terminal)
        if donor.state != ACTIVE:
            raise RelayError(
                f"donor {auth.from_terminal} cannot hand over: state {donor.state}")
        window_key = (auth.program_id, auth.index, auth.day)
        if window_key in self._swapped_windows:
            raise RelayError("this screening window already had its one swap connection")
        if not (auth.valid_after <= now <= auth.valid_before):
            raise RelayError("handover outside the authorized rotation window")

        # The handover history itself must be the donor gate's own signed record.
        donor_body = {k: v for k, v in signed_record.items() if k != "record_sig"}
        if not crypto.verify(donor.public, DOMAIN["handover_record"],
                             donor_body, signed_record.get("record_sig")):
            raise RelayError("handover record signature does not match the donor gate")
        if (donor_body["program_id"], donor_body["index"], donor_body["day"]) != window_key:
            raise RelayError("handover record does not name the authorized screening")

        self._swapped_windows.add(window_key)
        donor.state = RETIRED
        donor.retired_at = now  # the donor's issuance cutoff, recorded offline
        relief.state = ACTIVE

        if mode == RELAY_OPEN:
            # No capability existed before the swap: open the entry now, and only
            # now.  It inherits the rotation's ordered generation.
            cert = self.provision_capability(
                auth.to_terminal,
                program_id=auth.program_id, index=auth.index, day=auth.day,
                tier=donor_body["tier"], generation=auth.sequence,
                valid_after=now, valid_before=relief_valid_before or auth.valid_before,
                mode=RELAY_OPEN,
            )
            cert_id = cert.cert_id
        else:
            cert = relief.cert_for(auth.program_id, auth.index, auth.day)
            if cert is None or cert.generation != auth.sequence:
                raise RelayError(
                    "pregranted relief device holds no matching generation-1 capability")
            cert_id = cert.cert_id

        envelope = {
            "donor_record": signed_record,
            "authorization_id": auth.authorization_id,
            "rotation": auth.to_signed(),
            "relief_cert_id": cert_id,
            "confirmed_at": now,
        }
        envelope["sig"] = self.key.sign(DOMAIN["handover_record"],
                                        {k: v for k, v in envelope.items() if k != "sig"})
        return envelope

    def verify_handover_confirmation(self, envelope: dict) -> dict:
        """Offline check used by the relief terminal when it takes over."""
        body = {k: v for k, v in envelope.items() if k != "sig"}
        if not crypto.verify(self.public, DOMAIN["handover_record"],
                             body, envelope.get("sig")):
            raise RelayError("handover confirmation signature invalid")
        auth = RotationAuthorization.from_signed(envelope["rotation"])
        if not self.verify_rotation(auth):
            raise RelayError("rotation inside confirmation is unknown")
        donor = self._require(auth.from_terminal)
        signed_record = envelope["donor_record"]
        donor_body = {k: v for k, v in signed_record.items() if k != "record_sig"}
        if not crypto.verify(donor.public, DOMAIN["handover_record"],
                             donor_body, signed_record.get("record_sig")):
            raise RelayError("donor record signature inside confirmation invalid")
        return body

    # -- issuance gating ------------------------------------------------- #
    def check_issuance(self, terminal_id: str, view, now: str) -> CapabilityCert:
        """The single screening-issuance entry: active device, current cert."""
        device = self._require(terminal_id)
        if device.state == RETIRED:
            raise RelayError(f"device {terminal_id} is retired; issuance refused")
        if device.state != ACTIVE:
            raise RelayError(f"device {terminal_id} is {device.state}; issuance refused")
        cert = device.cert_for(view.program_id, view.index, view.day.isoformat())
        if cert is None:
            raise RelayError(
                f"device {terminal_id} holds no issuing capability for this screening")
        if not (cert.valid_after <= now <= cert.valid_before):
            raise RelayError("issuing capability is outside its validity window")
        if cert.tier != view.tier:
            raise RelayError("capability tier does not match the screening")
        return cert

    def retire(self, terminal_id: str, now: str | None = None) -> None:
        """Administrative retirement outside a handover (also stops issuance)."""
        device = self._require(terminal_id)
        device.state = RETIRED
        device.retired_at = now


# --------------------------------------------------------------------------- #
# Admission credential service
# --------------------------------------------------------------------------- #
class AdmissionCredentialService:
    """Issues walk-up credentials per the device service's current capabilities."""

    def __init__(self, devices: DeviceManagementService,
                 service_id: str = "credential-svc-synth-01"):
        self.service_id = service_id
        self.devices = devices
        self._seq_per_terminal: dict[str, int] = {}
        self.issued: dict[str, AdmissionCredential] = {}

    def issue(self, terminal, *, nonce: str, now: str) -> AdmissionCredential:
        """Mint one single-screening credential if the gate may still issue."""
        view = terminal.view
        cert = self.devices.check_issuance(terminal.terminal_id, view, now)
        self._seq_per_terminal[terminal.terminal_id] = \
            self._seq_per_terminal.get(terminal.terminal_id, 0) + 1
        seq = self._seq_per_terminal[terminal.terminal_id]
        credential = AdmissionCredential(
            credential_id=f"{terminal.terminal_id}-adm-{seq:06d}",
            cert_id=cert.cert_id,
            terminal_id=terminal.terminal_id,
            program_id=view.program_id,
            index=view.index,
            day=view.day.isoformat(),
            tier=view.tier,
            generation=cert.generation,
            issued_at=now,
            nonce=nonce,
            sig={},
        )
        credential = AdmissionCredential(**{**credential.__dict__, "sig": terminal.key.sign(
            DOMAIN["relay_credential"], credential.payload())})
        self.issued[credential.credential_id] = credential
        return credential

    def verifier(self, view, now: str):
        """Return an offline ``verify(credential, view, nonce)`` closure for a door."""
        registry = self.devices.registry()

        def _verify(credential: dict, door_view, nonce: str) -> str:
            try:
                cred = AdmissionCredential.from_signed(credential)
            except (KeyError, ValueError) as exc:
                raise ValueError("malformed relay credential") from exc
            entry = registry.get(cred.cert_id)
            if entry is None:
                raise ValueError("credential references an unknown capability cert")
            cert = CapabilityCert.from_signed(entry["cert"])
            if not self.devices.verify_cert(cert):
                raise ValueError("capability cert signature invalid")
            if cert.terminal_id != cred.terminal_id or entry["terminal_id"] != cred.terminal_id:
                raise ValueError("credential was not minted by the cert's device")
            if (cred.program_id, cred.index, cred.day, cred.tier) != (
                    door_view.program_id, door_view.index,
                    door_view.day.isoformat(), door_view.tier):
                raise ValueError("credential is for another screening")
            if cred.generation != cert.generation:
                raise ValueError("credential generation does not match the capability")
            if not (cert.valid_after <= cred.issued_at <= cert.valid_before):
                # The cutoff rule: anything stamped after the capability window
                # (e.g. by a retired gate that kept its signing key) is not a
                # legal credential, even though the device signature is genuine.
                raise ValueError("credential was minted outside the issuance window")
            if entry["retired_at"] is not None and cred.issued_at > entry["retired_at"]:
                # The device was retired at a known cutoff; pre-cutoff passes
                # remain valid, anything stamped later is a post-retirement forgery.
                raise ValueError("credential was minted after the device retired")
            if cred.nonce != nonce:
                raise ValueError("credential nonce mismatch")
            terminal_pub = crypto.PublicKey.from_hex(entry["terminal_pub"])
            if not crypto.verify(terminal_pub, DOMAIN["relay_credential"],
                                 cred.payload(), cred.sig):
                raise ValueError("credential signature invalid")
            return cred.credential_id

        return _verify


def sign_handover_record(terminal, record: dict) -> dict:
    """Let the donor gate sign the minimal history it hands over."""
    out = dict(record)
    out["record_sig"] = terminal.key.sign(DOMAIN["handover_record"], record)
    return out
