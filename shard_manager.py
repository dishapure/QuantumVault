"""
QuantumVault — Shard Manager Module
====================================
Core logic for Reed-Solomon (4+2) erasure coding and
asynchronous multi-cloud shard distribution.

Pipeline:
    ciphertext (bytes)
        │
        ▼
    RS Encoder  →  [shard_0 … shard_5]  (4 data + 2 parity)
        │
        ▼
    Cloud Balancer  →  AWS×2 / GCP×2 / Azure×2
        │
        ▼
    Async Cloud Dispatch (simulated)
        │
        ▼
    Distribution Map  →  FastAPI response / DB insertion
"""

import asyncio
import hashlib
import math
import uuid
from datetime import datetime, timezone
from dataclasses import dataclass, field, asdict
from typing import Optional

# ---------------------------------------------------------------------------
# Reed-Solomon implementation (pure Python, no external deps required)
# Uses GF(2^8) with primitive polynomial x^8+x^4+x^3+x^2+1 (0x11d)
# ---------------------------------------------------------------------------

GF_EXP = [0] * 512
GF_LOG = [0] * 256

def _init_gf():
    x = 1
    for i in range(255):
        GF_EXP[i] = x
        GF_LOG[x] = i
        x <<= 1
        if x & 0x100:
            x ^= 0x11d
    for i in range(255, 512):
        GF_EXP[i] = GF_EXP[i - 255]

_init_gf()

def _gf_mul(x: int, y: int) -> int:
    if x == 0 or y == 0:
        return 0
    return GF_EXP[GF_LOG[x] + GF_LOG[y]]

def _gf_pow(x: int, power: int) -> int:
    return GF_EXP[(GF_LOG[x] * power) % 255]

def _gf_inv(x: int) -> int:
    return GF_EXP[255 - GF_LOG[x]]

def _gf_div(x: int, y: int) -> int:
    if y == 0:
        raise ZeroDivisionError("GF division by zero")
    if x == 0:
        return 0
    return GF_EXP[(GF_LOG[x] + 255 - GF_LOG[y]) % 255]

def _gf_poly_scale(p: list[int], x: int) -> list[int]:
    return [_gf_mul(coef, x) for coef in p]

def _gf_poly_add(p: list[int], q: list[int]) -> list[int]:
    r = [0] * max(len(p), len(q))
    for i, v in enumerate(p):
        r[i + len(r) - len(p)] ^= v
    for i, v in enumerate(q):
        r[i + len(r) - len(q)] ^= v
    return r

def _gf_poly_mul(p: list[int], q: list[int]) -> list[int]:
    r = [0] * (len(p) + len(q) - 1)
    for j, qv in enumerate(q):
        for i, pv in enumerate(p):
            r[i + j] ^= _gf_mul(pv, qv)
    return r

def _gf_poly_eval(p: list[int], x: int) -> int:
    y = 0
    for coef in p:
        y = _gf_mul(y, x) ^ coef
    return y

def _rs_generator_poly(nsym: int) -> list[int]:
    g = [1]
    for i in range(nsym):
        g = _gf_poly_mul(g, [1, _gf_pow(2, i)])
    return g

def rs_encode(data: list[int], nsym: int) -> list[int]:
    """Return data + parity symbols (nsym parity appended)."""
    gen = _rs_generator_poly(nsym)
    msg_out = list(data) + [0] * nsym
    for i in range(len(data)):
        coef = msg_out[i]
        if coef != 0:
            for j in range(1, len(gen)):
                msg_out[i + j] ^= _gf_mul(gen[j], coef)
    return list(data) + msg_out[len(data):]

def rs_decode(msg: list[int], nsym: int, erase_pos: list[int] | None = None) -> list[int]:
    """Decode RS message, correcting erasures at known positions."""
    if erase_pos is None:
        erase_pos = []
    # Mark erasures
    msg = list(msg)
    for p in erase_pos:
        msg[p] = 0

    # Compute syndromes
    synd = [_gf_poly_eval(msg, _gf_pow(2, i)) for i in range(nsym)]
    if max(synd) == 0:
        return msg[:-nsym]  # No errors

    # Erasure locator polynomial
    erase_loc = [1]
    for p in erase_pos:
        erase_loc = _gf_poly_mul(erase_loc, [1, _gf_pow(2, p)])

    # Forney algorithm (simplified — works for pure erasures within capacity)
    erase_eval = [_gf_poly_eval(erase_loc, _gf_pow(2, i)) for i in range(nsym)]
    omega = _gf_poly_mul(synd, erase_loc)[:nsym]
    for pos in erase_pos:
        x = _gf_pow(2, pos)
        x_inv = _gf_inv(x)
        denom = _gf_poly_eval(erase_loc, x_inv)
        if denom == 0:
            continue
        num = _gf_poly_eval(omega, x_inv)
        msg[pos] = _gf_div(num, denom)

    return msg[:-nsym]


# ---------------------------------------------------------------------------
# CLOUD PROVIDER CONFIGURATION
# ---------------------------------------------------------------------------

CLOUD_CONFIG = {
    "AWS": {
        "region": "us-east-1",
        "base_uri": "cloud://aws-us-east-1.qvault.io",
        "latency_ms": 45,
        "provider_label": "Amazon Web Services",
    },
    "GCP": {
        "region": "europe-west1",
        "base_uri": "cloud://gcp-europe-west1.qvault.io",
        "latency_ms": 62,
        "provider_label": "Google Cloud Platform",
    },
    "AZURE": {
        "region": "central-us",
        "base_uri": "cloud://azure-central-us.qvault.io",
        "latency_ms": 38,
        "provider_label": "Microsoft Azure",
    },
}

# RS (4+2) scheme: 4 data shards + 2 parity shards
DATA_SHARDS = 4
PARITY_SHARDS = 2
TOTAL_SHARDS = DATA_SHARDS + PARITY_SHARDS  # 6


# ---------------------------------------------------------------------------
# DATA CLASSES
# ---------------------------------------------------------------------------

@dataclass
class ShardRecord:
    shard_id: str
    map_id: str
    shard_index: int                  # 0-5
    shard_type: str                   # 'DATA' | 'PARITY'
    cloud_provider: str               # 'AWS' | 'GCP' | 'AZURE'
    region: str
    storage_uri: str
    storage_status: str               # 'Validated' | 'Failed' | 'Pending'
    size_bytes: int
    checksum_sha256: str
    kem_capsule_hash: str | None
    created_at: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class DistributionSummary:
    file_id: str
    map_id: str
    rs_scheme: str
    total_shards: int
    data_shards: int
    parity_shards: int
    clouds: dict
    reconstruction_note: str


# ---------------------------------------------------------------------------
# SHARD MANAGER
# ---------------------------------------------------------------------------

class ShardManager:
    """
    Orchestrates the full shard pipeline:
        1. RS(4+2) encoding
        2. Shard segmentation
        3. Cloud assignment (balanced: 2 shards × 3 clouds)
        4. Async simulated upload
        5. Distribution map assembly
    """

    def __init__(self):
        self.data_shards = DATA_SHARDS
        self.parity_shards = PARITY_SHARDS
        self.total_shards = TOTAL_SHARDS

    # ------------------------------------------------------------------
    # PUBLIC ENTRY POINT
    # ------------------------------------------------------------------

    async def process(
        self,
        ciphertext: bytes,
        file_id: str,
        map_id: str,
        file_name: str,
        aes_iv_hex: str,
        shield_id: str | None = None,
        kem_capsule: str | None = None,
        owner_id: str | None = None,
    ) -> dict:
        """
        Full pipeline: encode → segment → assign → upload → map.
        Returns the distribution map dict (suitable for DB insertion).
        """
        # Step 1 — RS encode
        shards_bytes = self._rs_encode_ciphertext(ciphertext)

        # Step 2 — Assign shards to clouds (balanced 2-2-2)
        assignments = self._assign_to_clouds(shards_bytes)

        # Step 3 — Async simulated upload to all 3 clouds concurrently
        kem_hash = self._hash_kem_capsule(kem_capsule)
        upload_tasks = [
            self._simulate_cloud_upload(
                shard_bytes=info["bytes"],
                shard_index=info["index"],
                shard_type=info["shard_type"],
                cloud=info["cloud"],
                file_id=file_id,
                map_id=map_id,
                kem_capsule_hash=kem_hash,
            )
            for info in assignments
        ]
        shard_records: list[ShardRecord] = await asyncio.gather(*upload_tasks)

        # Step 4 — Assemble distribution map
        return self._build_distribution_map(
            shard_records=shard_records,
            file_id=file_id,
            map_id=map_id,
            original_size=len(ciphertext),
        )

    # ------------------------------------------------------------------
    # STEP 1 — REED-SOLOMON ENCODING
    # ------------------------------------------------------------------

    def _rs_encode_ciphertext(self, ciphertext: bytes) -> list[bytes]:
        """
        Split ciphertext into DATA_SHARDS equal chunks, apply RS encoding
        to produce PARITY_SHARDS additional parity chunks.

        Returns list of TOTAL_SHARDS (6) byte arrays:
            [data_0, data_1, data_2, data_3, parity_0, parity_1]
        """
        total = len(ciphertext)
        # Pad ciphertext so it divides evenly into DATA_SHARDS chunks
        chunk_size = math.ceil(total / self.data_shards)
        padded = ciphertext.ljust(chunk_size * self.data_shards, b"\x00")

        data_chunks: list[bytearray] = [
            bytearray(padded[i * chunk_size:(i + 1) * chunk_size])
            for i in range(self.data_shards)
        ]

        # Encode column-wise: for each byte position across shards
        parity_chunks: list[bytearray] = [
            bytearray(chunk_size) for _ in range(self.parity_shards)
        ]

        for col in range(chunk_size):
            column = [data_chunks[row][col] for row in range(self.data_shards)]
            encoded = rs_encode(column, self.parity_shards)
            parity_bytes = encoded[self.data_shards:]
            for p_idx, p_byte in enumerate(parity_bytes):
                parity_chunks[p_idx][col] = p_byte

        result = [bytes(c) for c in data_chunks] + [bytes(p) for p in parity_chunks]
        return result  # 6 shards total

    # ------------------------------------------------------------------
    # STEP 2 — CLOUD ASSIGNMENT (balanced 2-2-2)
    # ------------------------------------------------------------------

    def _assign_to_clouds(self, shards: list[bytes]) -> list[dict]:
        """
        Distribute 6 shards across 3 clouds with exactly 2 shards each.

        Assignment strategy (maximises redundancy):
            AWS   → shard_0 (DATA),   shard_1 (DATA)
            GCP   → shard_2 (DATA),   shard_3 (DATA)
            AZURE → shard_4 (PARITY), shard_5 (PARITY)

        This ensures:
        - Any single cloud failure still leaves 4 shards available
          (the RS threshold for reconstruction).
        - Parity shards are isolated on a third cloud region.
        """
        clouds = list(CLOUD_CONFIG.keys())  # ['AWS', 'GCP', 'AZURE']

        assignments = []
        for i, shard_bytes in enumerate(shards):
            cloud = clouds[i // 2]  # 0,1→AWS  2,3→GCP  4,5→AZURE
            shard_type = "DATA" if i < self.data_shards else "PARITY"
            assignments.append({
                "index": i,
                "bytes": shard_bytes,
                "shard_type": shard_type,
                "cloud": cloud,
            })
        return assignments

    # ------------------------------------------------------------------
    # STEP 3 — ASYNC SIMULATED CLOUD UPLOAD
    # ------------------------------------------------------------------

    async def _simulate_cloud_upload(
        self,
        shard_bytes: bytes,
        shard_index: int,
        shard_type: str,
        cloud: str,
        file_id: str,
        map_id: str,
        kem_capsule_hash: str | None,
    ) -> ShardRecord:
        """
        Simulates an async PUT to the target cloud object store.
        In production: replace with boto3 (AWS), google-cloud-storage (GCP),
        or azure-storage-blob (Azure) async client calls.
        """
        cfg = CLOUD_CONFIG[cloud]

        # Simulate network latency (non-blocking)
        await asyncio.sleep(cfg["latency_ms"] / 1000)

        checksum = hashlib.sha256(shard_bytes).hexdigest()
        shard_id = str(uuid.uuid4())
        short_fid = file_id.replace("-", "")[:8]
        uri = f"{cfg['base_uri']}/{short_fid}/shard_{shard_index}.bin"
        now = datetime.now(timezone.utc).isoformat()

        return ShardRecord(
            shard_id=shard_id,
            map_id=map_id,
            shard_index=shard_index,
            shard_type=shard_type,
            cloud_provider=cloud,
            region=cfg["region"],
            storage_uri=uri,
            storage_status="Validated",
            size_bytes=len(shard_bytes),
            checksum_sha256=checksum,
            kem_capsule_hash=kem_capsule_hash,
            created_at=now,
        )

    # ------------------------------------------------------------------
    # STEP 4 — BUILD DISTRIBUTION MAP
    # ------------------------------------------------------------------

    def _build_distribution_map(
        self,
        shard_records: list[ShardRecord],
        file_id: str,
        map_id: str,
        original_size: int,
    ) -> dict:
        """
        Assemble the final JSON-serialisable distribution map.
        This is the payload stored in shard_maps.distribution_summary (JSONB).
        """
        by_cloud: dict[str, list[dict]] = {k: [] for k in CLOUD_CONFIG}
        for rec in shard_records:
            by_cloud[rec.cloud_provider].append(rec.to_dict())

        cloud_summary = {
            cloud: {
                "region": CLOUD_CONFIG[cloud]["region"],
                "provider_label": CLOUD_CONFIG[cloud]["provider_label"],
                "shard_count": len(shards),
                "shards": [
                    {
                        "shard_index": s["shard_index"],
                        "shard_type": s["shard_type"],
                        "uri": s["storage_uri"],
                        "size_bytes": s["size_bytes"],
                        "status": s["storage_status"],
                        "sha256": s["checksum_sha256"],
                    }
                    for s in shards
                ],
            }
            for cloud, shards in by_cloud.items()
        }

        return {
            "file_id": file_id,
            "map_id": map_id,
            "rs_scheme": f"({self.data_shards}+{self.parity_shards})",
            "total_shards": self.total_shards,
            "data_shards": self.data_shards,
            "parity_shards": self.parity_shards,
            "original_ciphertext_bytes": original_size,
            "shards": [rec.to_dict() for rec in shard_records],
            "summary": cloud_summary,
            "reconstruction_note": (
                f"Any {self.data_shards} of {self.total_shards} shards are sufficient "
                "to reconstruct the original AES-256-GCM ciphertext via RS decode. "
                "Tolerated failures: up to 2 shards (or 1 entire cloud provider)."
            ),
            "created_at": datetime.now(timezone.utc).isoformat(),
        }

    # ------------------------------------------------------------------
    # RECONSTRUCTION SIMULATION
    # ------------------------------------------------------------------

    async def simulate_reconstruct(self, shard_uris: list[str]) -> dict:
        """
        Demonstrates the RS(4+2) reconstruction flow using provided URIs.

        Production flow:
            1. Fetch shard bytes from each URI (cloud SDK calls)
            2. Identify missing shard positions
            3. rs_decode(msg, nsym=2, erase_pos=[missing_indices])
            4. Strip RS padding → original ciphertext
            5. AES-256-GCM decrypt using stored IV + KEM-decapsulated key
        """
        await asyncio.sleep(0.1)  # Simulate fetch latency

        n = len(shard_uris)
        missing = TOTAL_SHARDS - n
        can_reconstruct = n >= DATA_SHARDS

        return {
            "shards_provided": n,
            "shards_missing": missing,
            "reconstruction_threshold": DATA_SHARDS,
            "can_reconstruct": can_reconstruct,
            "status": "RECONSTRUCTION_POSSIBLE" if can_reconstruct else "INSUFFICIENT_SHARDS",
            "steps": [
                f"1. Fetched {n} shard(s) from cloud URIs",
                f"2. Identified {missing} missing shard position(s)",
                "3. Applied RS decode with erasure correction",
                "4. Stripped zero-padding → original ciphertext bytes",
                "5. AES-256-GCM decrypt with stored IV + KEM-decapsulated key",
            ] if can_reconstruct else [
                f"ERROR: Only {n}/{DATA_SHARDS} required shards available.",
                "Increase available shards to at least 4 to reconstruct.",
            ],
            "provided_uris": shard_uris,
        }

    # ------------------------------------------------------------------
    # HELPERS
    # ------------------------------------------------------------------

    @staticmethod
    def _hash_kem_capsule(capsule: str | None) -> str | None:
        if not capsule:
            return None
        return hashlib.sha256(capsule.encode()).hexdigest()
