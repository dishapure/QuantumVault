"""
QuantumVault — Pydantic Models
Request/Response schemas for FastAPI endpoints.
"""

from __future__ import annotations
from typing import Optional, Any
from pydantic import BaseModel, Field, field_validator
import uuid


# ---------------------------------------------------------------------------
# HEALTH
# ---------------------------------------------------------------------------

class HealthResponse(BaseModel):
    status: str
    encryption: str
    kem: str
    erasure_scheme: str
    clouds: list[str]
    timestamp: str


# ---------------------------------------------------------------------------
# SHARD RECORD (mirrors shards DB table)
# ---------------------------------------------------------------------------

class ShardDetail(BaseModel):
    shard_id: str
    map_id: str
    shard_index: int = Field(..., ge=0, le=5)
    shard_type: str = Field(..., pattern="^(DATA|PARITY)$")
    cloud_provider: str = Field(..., pattern="^(AWS|GCP|AZURE)$")
    region: str
    storage_uri: str
    storage_status: str
    size_bytes: int
    checksum_sha256: str
    kem_capsule_hash: Optional[str] = None
    created_at: str

    model_config = {"from_attributes": True}


# ---------------------------------------------------------------------------
# UPLOAD RESPONSE (primary /upload-shard endpoint)
# ---------------------------------------------------------------------------

class UploadShardResponse(BaseModel):
    file_id: str
    shard_map_id: str
    file_name: str
    original_size_bytes: int
    shards: list[ShardDetail]
    distribution_summary: dict[str, Any]
    status: str
    created_at: str

    model_config = {"json_schema_extra": {
        "example": {
            "file_id": "f1a2b3c4-...",
            "shard_map_id": "sm-001-...",
            "file_name": "medical_records.enc",
            "original_size_bytes": 204800,
            "status": "SHARDED",
            "shards": [
                {
                    "shard_index": 0,
                    "shard_type": "DATA",
                    "cloud_provider": "AWS",
                    "region": "us-east-1",
                    "storage_uri": "cloud://aws-us-east-1.qvault.io/abcd1234/shard_0.bin",
                    "storage_status": "Validated",
                    "size_bytes": 51200,
                }
            ],
        }
    }}


# ---------------------------------------------------------------------------
# SHARD MAP RESPONSE
# ---------------------------------------------------------------------------

class ShardMapResponse(BaseModel):
    map_id: str
    status: str
    message: str
    reconstruction_threshold: int
    total_shards: int


# ---------------------------------------------------------------------------
# RECONSTRUCT REQUEST
# ---------------------------------------------------------------------------

class ReconstructRequest(BaseModel):
    shard_uris: list[str] = Field(
        ...,
        min_length=1,
        description="List of shard storage URIs (minimum 4 required for RS(4+2))",
    )
    aes_iv_hex: Optional[str] = Field(
        None,
        description="96-bit GCM IV required for final AES decryption after reconstruction",
    )
    shield_id: Optional[str] = Field(
        None,
        description="UUID of the PQ shield to use for KEM decapsulation",
    )

    @field_validator("shard_uris")
    @classmethod
    def check_uris(cls, v: list[str]) -> list[str]:
        for uri in v:
            if not uri.startswith("cloud://"):
                raise ValueError(f"Invalid shard URI format: {uri!r}. Must start with 'cloud://'")
        return v

    model_config = {"json_schema_extra": {
        "example": {
            "shard_uris": [
                "cloud://aws-us-east-1.qvault.io/f1a2b3c4/shard_0.bin",
                "cloud://aws-us-east-1.qvault.io/f1a2b3c4/shard_1.bin",
                "cloud://gcp-europe-west1.qvault.io/f1a2b3c4/shard_2.bin",
                "cloud://gcp-europe-west1.qvault.io/f1a2b3c4/shard_3.bin",
            ],
            "aes_iv_hex": "a3b2c1d0e7f856ab",
        }
    }}


# ---------------------------------------------------------------------------
# DATABASE INSERT MODELS (for SQLAlchemy / asyncpg)
# ---------------------------------------------------------------------------

class VaultFileCreate(BaseModel):
    file_id: str
    file_name: str
    owner_id: Optional[str] = None
    file_size_bytes: int
    status: str = "Sharded"
    shield_id: Optional[str] = None
    aes_iv_hex: str


class ShardMapCreate(BaseModel):
    map_id: str
    file_id: str
    distribution_summary: dict[str, Any]
    total_shards: int = 6
    data_shards: int = 4
    parity_shards: int = 2
    rs_scheme: str = "(4+2)"


class ShardCreate(BaseModel):
    shard_id: str
    map_id: str
    shard_index: int
    shard_type: str
    cloud_provider: str
    storage_uri: str
    storage_status: str = "Validated"
    kem_capsule_hash: Optional[str] = None
    size_bytes: int
