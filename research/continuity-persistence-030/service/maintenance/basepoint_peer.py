"""Verify the two native feature selections' public corpus with the independent OpenSSL peer."""
import argparse
import hashlib
import json
from pathlib import Path
import sys


def verify(corpus, reference, provider):
    sys.path.insert(0,str(reference))
    from qperiapt_continuity_reference.provider import load_provider
    crypto, backend = load_provider(provider)
    from cryptography.exceptions import InvalidSignature
    from qperiapt_continuity_reference.wire import Reader, VerificationKey, require

    payload = corpus.read_bytes()
    stream = Reader(payload)
    keys, accepted, rejected = [], 0, 0
    for index in range(1,5):
        key = VerificationKey(stream.take(1985))
        require(all(not key.shares_component(other) for other in keys),"public fixture key was reused")
        keys.append(key)
        for purpose in (7,8):
            for size in (0,1,31,32,135,136,241,1024):
                wire = stream.take(stream.integer(4))
                body = bytes([index])*size + size.to_bytes(4,"big")
                require(key.open(wire,purpose,len(body)) == body,"different signed content")
                accepted += 1
                bad_pq, bad_ec = bytearray(wire), bytearray(wire)
                bad_pq[4 + len(body)] ^= 1
                bad_ec[4 + len(body) + 3309] ^= 1
                for changed, context in ((wire,15-purpose),(bytes(bad_pq),purpose),(bytes(bad_ec),purpose)):
                    try:
                        key.open(changed,context,len(body))
                    except (InvalidSignature,ValueError):
                        rejected += 1
                    else:
                        raise ValueError("altered original envelope accepted")
    stream.finish()
    require(accepted == 64 and rejected == 192,"incomplete independent provider run")
    return {"public_sha256":hashlib.sha256(payload).hexdigest(),"bytes":len(payload),"keys":len(keys),
            "verified":accepted,"rejected":rejected,"cryptography":crypto.__version__,"openssl":backend.openssl_version_text()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("corpus","reference","provider"):
        parser.add_argument(name,type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.corpus.resolve(),args.reference.resolve(),args.provider.resolve()),indent=2,sort_keys=True))
