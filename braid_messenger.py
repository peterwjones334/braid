"""
Braid Messenger — improved peering, authenticated send/receive, and CLI.

Educational demo only. Braid-group conjugacy cryptography is insecure
against known attacks. Do not use for real communications.
"""
from __future__ import annotations

import json
import secrets
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from braid_crypto_improved import (
    Braid,
    Party,
    encrypt_to_public,
    decrypt_from_public,
    random_element,
    setup,
)

# ------------------------------------------------------------------
# Serialization helpers
# ------------------------------------------------------------------

def braid_to_dict(b: Braid) -> dict:
    return {"n": b.n, "word": list(b.word)}


def braid_from_dict(d: dict) -> Braid:
    return Braid(d["n"], tuple(d["word"]))


# ------------------------------------------------------------------
# Message envelope
# ------------------------------------------------------------------

@dataclass
class Envelope:
    """Wire format for a message between peers."""
    sender: str
    recipient: str
    ciphertext: bytes
    timestamp: float = field(default_factory=time.time)
    seq: int = 0

    def __repr__(self) -> str:
        age = time.time() - self.timestamp
        return (f"Envelope(from={self.sender!r}, to={self.recipient!r}, "
                f"len={len(self.ciphertext)}, age={age:.1f}s, seq={self.seq})")


# ------------------------------------------------------------------
# Peering network
# ------------------------------------------------------------------

class PeeringNetwork:
    """
    Directory + message bus with explicit peering relationships.

    Peering establishes a mutual relationship and confirms that both
    sides have published public keys. After peering, either side can
    send encrypted, authenticated messages to the other.

    Sender identity is bound into the AEAD associated data so that
    a mismatched sender name causes decryption to fail.
    """

    def __init__(self, n: int = 20, secret_length: int = 24):
        self.n = n
        self.secret_length = secret_length
        self.x, self.lb_idx, self.rb_idx = setup(n, x_length=secret_length)
        self.parties: Dict[str, Party] = {}
        self.public_keys: Dict[str, Dict[str, Braid]] = {}
        self.inboxes: Dict[str, List[Envelope]] = {}
        # Explicit mutual peer relationships
        self.peers: Dict[str, Set[str]] = {}
        # Replay protection: (sender, recipient) -> set of seen sequence numbers
        self.seen_seqs: Dict[Tuple[str, str], Set[int]] = {}
        self._seq = 0
        self.rng = secrets.SystemRandom()

    # ----- identity management -----

    def create_party(self, name: str) -> Party:
        """Create a new party with fresh LB and RB secrets."""
        if name in self.parties:
            raise ValueError(f"party {name!r} already exists")
        lb = random_element(self.lb_idx, self.secret_length, self.rng)
        rb = random_element(self.rb_idx, self.secret_length, self.rng)
        party = Party(name, self.n, lb, rb)
        self.parties[name] = party
        self.inboxes[name] = []
        self.peers[name] = set()
        self.public_keys[name] = {
            "lb": party.lb_public(self.x),
            "rb": party.rb_public(self.x),
        }
        return party

    def list_parties(self) -> List[str]:
        return sorted(self.parties.keys())

    # ----- public key export / import -----

    def export_public_key(self, name: str) -> str:
        """Serialize a party's public keys to a JSON string."""
        if name not in self.public_keys:
            raise ValueError(f"unknown party {name!r}")
        data = {
            "name": name,
            "lb": braid_to_dict(self.public_keys[name]["lb"]),
            "rb": braid_to_dict(self.public_keys[name]["rb"]),
        }
        return json.dumps(data, separators=(",", ":"))

    def import_public_key(self, data: str) -> str:
        """
        Import a public key published by another party.
        Returns the imported name. Does not create a local secret.
        """
        obj = json.loads(data)
        name = obj["name"]
        if name in self.parties:
            raise ValueError(f"local party {name!r} already exists; "
                             "import is for remote keys only")
        self.public_keys[name] = {
            "lb": braid_from_dict(obj["lb"]),
            "rb": braid_from_dict(obj["rb"]),
        }
        # Remote party has no local secret; mark it as known
        if name not in self.peers:
            self.peers[name] = set()
        return name

    # ----- peering -----

    def peer(self, a_name: str, b_name: str) -> None:
        """
        Establish a bidirectional peering relationship.

        Both parties must have published public keys. After this call
        either side can encrypt to the other.
        """
        if a_name not in self.public_keys or b_name not in self.public_keys:
            raise ValueError("both parties must have published public keys")
        if a_name == b_name:
            raise ValueError("cannot peer with self")
        self.peers.setdefault(a_name, set()).add(b_name)
        self.peers.setdefault(b_name, set()).add(a_name)
        print(f"  {a_name} ↔ {b_name}  peered")

    def unpeer(self, a_name: str, b_name: str) -> None:
        """Remove a bidirectional peering relationship."""
        self.peers.get(a_name, set()).discard(b_name)
        self.peers.get(b_name, set()).discard(a_name)
        print(f"  {a_name} ↔ {b_name}  unpeered")

    def is_peered(self, a_name: str, b_name: str) -> bool:
        return b_name in self.peers.get(a_name, set())

    def list_peers(self, name: str) -> List[str]:
        return sorted(self.peers.get(name, set()))

    # ----- send / receive -----

    def _aad(self, sender: str, recipient: str, seq: int) -> bytes:
        """Associated data that binds identity and sequence number."""
        return f"braid-msg|{sender}|{recipient}|{seq}".encode()

    def send(self, sender_name: str, recipient_name: str,
             message: str | bytes) -> Envelope:
        """
        Encrypt a message from sender to recipient and deliver it
        into the recipient's inbox.

        Requires an explicit peering relationship. Sender identity
        and sequence number are bound into the AEAD AAD.
        """
        if sender_name not in self.parties:
            raise ValueError(f"unknown sender {sender_name!r}")
        if recipient_name not in self.public_keys:
            raise ValueError(f"unknown recipient {recipient_name!r}")
        if not self.is_peered(sender_name, recipient_name):
            raise ValueError(f"{sender_name!r} is not peered with {recipient_name!r}")

        sender = self.parties[sender_name]
        recipient_rb_pub = self.public_keys[recipient_name]["rb"]

        if isinstance(message, str):
            message = message.encode()

        self._seq += 1
        seq = self._seq
        aad = self._aad(sender_name, recipient_name, seq)
        ciphertext = encrypt_to_public(sender, recipient_rb_pub, self.x, message, aad=aad)

        env = Envelope(
            sender=sender_name,
            recipient=recipient_name,
            ciphertext=ciphertext,
            seq=seq,
        )
        # Only deliver to a local inbox if the recipient is local
        if recipient_name in self.inboxes:
            self.inboxes[recipient_name].append(env)
        return env

    def receive(self, recipient_name: str,
                envelope: Optional[Envelope] = None) -> str:
        """
        Decrypt and return the next (or specified) message for a party.

        Verifies:
          - envelope is addressed to this party
          - sender is peered
          - sequence number has not been seen before (replay protection)
          - AAD matches (sender identity + sequence are authenticated)
        """
        if recipient_name not in self.parties:
            raise ValueError(f"unknown recipient {recipient_name!r}")

        if envelope is None:
            if not self.inboxes[recipient_name]:
                raise ValueError("inbox empty")
            envelope = self.inboxes[recipient_name].pop(0)
        else:
            try:
                self.inboxes[recipient_name].remove(envelope)
            except ValueError:
                pass

        if envelope.recipient != recipient_name:
            raise ValueError("envelope is not addressed to this party")
        if not self.is_peered(recipient_name, envelope.sender):
            raise ValueError(f"not peered with {envelope.sender!r}")

        # Replay protection
        key = (envelope.sender, recipient_name)
        seen = self.seen_seqs.setdefault(key, set())
        if envelope.seq in seen:
            raise ValueError(f"replay detected: seq={envelope.seq} already accepted")
        seen.add(envelope.seq)

        sender_lb_pub = self.public_keys[envelope.sender]["lb"]
        recipient = self.parties[recipient_name]
        aad = self._aad(envelope.sender, recipient_name, envelope.seq)
        plaintext = decrypt_from_public(recipient, sender_lb_pub, self.x,
                                        envelope.ciphertext, aad=aad)
        return plaintext.decode()

    def inbox(self, name: str, peer: Optional[str] = None) -> List[Envelope]:
        """Return unread envelopes, optionally filtered by sender."""
        msgs = self.inboxes.get(name, [])
        if peer is not None:
            msgs = [e for e in msgs if e.sender == peer]
        return list(msgs)

    def inbox_size(self, name: str) -> int:
        return len(self.inboxes.get(name, []))


# ------------------------------------------------------------------
# Interactive CLI
# ------------------------------------------------------------------

HELP = """
Commands:
  create <name>                 Create a new local party
  list                          List all known parties
  peers <name>                  List peers of a party
  peer <a> <b>                  Peer two parties
  unpeer <a> <b>                Remove a peering
  export <name>                 Export a party's public key (JSON)
  import <json>                 Import a remote public key
  send <from> <to> <msg...>     Send an encrypted message
  inbox <name> [peer]           Show unread messages (optionally from one peer)
  read <name>                   Read (decrypt) the oldest message
  read <name> <seq>             Read a specific message by sequence number
  demo                          Run a scripted Alice/Bob/Carol demo
  help                          Show this help
  quit                          Exit
"""

def interactive_ui() -> None:
    print("=" * 60)
    print(" Braid Messenger  —  educational demo (improved)")
    print(" WARNING: braid conjugacy crypto is insecure")
    print("=" * 60)
    print(HELP)

    net = PeeringNetwork(n=16, secret_length=20)

    while True:
        try:
            line = input("\nbraid> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nbye")
            break
        if not line:
            continue
        parts = line.split()
        cmd = parts[0].lower()

        try:
            if cmd in ("quit", "exit", "q"):
                print("bye")
                break

            elif cmd == "help":
                print(HELP)

            elif cmd == "create" and len(parts) == 2:
                net.create_party(parts[1])
                print(f"  created party {parts[1]!r}")

            elif cmd == "list":
                names = net.list_parties()
                if not names:
                    print("  (no parties)")
                else:
                    for n in names:
                        size = net.inbox_size(n)
                        peers = net.list_peers(n)
                        print(f"  {n}  (inbox: {size}, peers: {peers})")

            elif cmd == "peers" and len(parts) == 2:
                print(f"  peers of {parts[1]}: {net.list_peers(parts[1])}")

            elif cmd == "peer" and len(parts) == 3:
                net.peer(parts[1], parts[2])

            elif cmd == "unpeer" and len(parts) == 3:
                net.unpeer(parts[1], parts[2])

            elif cmd == "export" and len(parts) == 2:
                print(net.export_public_key(parts[1]))

            elif cmd == "import" and len(parts) >= 2:
                data = " ".join(parts[1:])
                name = net.import_public_key(data)
                print(f"  imported public key for {name!r}")

            elif cmd == "send" and len(parts) >= 4:
                sender, recipient = parts[1], parts[2]
                msg = " ".join(parts[3:])
                env = net.send(sender, recipient, msg)
                print(f"  sent  {env}")

            elif cmd == "inbox" and len(parts) in (2, 3):
                name = parts[1]
                peer = parts[2] if len(parts) == 3 else None
                msgs = net.inbox(name, peer)
                if not msgs:
                    print(f"  {name}'s inbox is empty")
                else:
                    print(f"  {name}'s inbox ({len(msgs)} message(s)):")
                    for env in msgs:
                        print(f"    seq={env.seq}  from={env.sender}")

            elif cmd == "read" and len(parts) in (2, 3):
                name = parts[1]
                if len(parts) == 3:
                    seq = int(parts[2])
                    found = None
                    for env in net.inbox(name):
                        if env.seq == seq:
                            found = env
                            break
                    if found is None:
                        print(f"  no message with seq={seq}")
                        continue
                    plaintext = net.receive(name, found)
                else:
                    plaintext = net.receive(name)
                print(f"  {name} reads: {plaintext!r}")

            elif cmd == "demo":
                _run_demo(net)

            else:
                print("  unknown command — type 'help'")

        except Exception as e:
            print(f"  error: {e}")


def _run_demo(net: PeeringNetwork) -> None:
    """Scripted demonstration of peering + authenticated send/receive."""
    print("\n--- Demo: Alice, Bob, Carol ---")
    for name in ("alice", "bob", "carol"):
        if name not in net.parties:
            net.create_party(name)
            print(f"  created {name}")

    net.peer("alice", "bob")
    net.peer("alice", "carol")
    net.peer("bob", "carol")

    print("\n  Alice → Bob: 'hello bob'")
    net.send("alice", "bob", "hello bob")

    print("  Bob → Alice: 'hi alice'")
    net.send("bob", "alice", "hi alice")

    print("  Alice → Carol: 'secret for carol'")
    net.send("alice", "carol", "secret for carol")

    print("\n  Bob reads his inbox:")
    while net.inbox_size("bob"):
        print("   ", net.receive("bob"))

    print("  Alice reads her inbox:")
    while net.inbox_size("alice"):
        print("   ", net.receive("alice"))

    print("  Carol reads her inbox:")
    while net.inbox_size("carol"):
        print("   ", net.receive("carol"))

    # Show export/import
    print("\n  Exporting Alice's public key:")
    pk = net.export_public_key("alice")
    print("   ", pk[:80] + "...")

    print("--- demo complete ---\n")


# ------------------------------------------------------------------
# Entry point
# ------------------------------------------------------------------

if __name__ == "__main__":
    interactive_ui()
