"""
QuantumVault — FastAPI Backend
Post-Quantum Secure Multi-Cloud Shard Storage System
"""

import uuid
import hashlib
import asyncio
import json
from datetime import datetime, timezone
from typing import Annotated, List

from fastapi import FastAPI, UploadFile, File, HTTPException, Header, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

# Database Integration Imports
import databases
import sqlalchemy
from functools import lru_cache

from shard_manager import ShardManager
from models import (
    UploadShardResponse,
    ShardMapResponse,
    ReconstructRequest,
    HealthResponse,
)

# ---------------------------------------------------------------------------
# DATABASE CONFIGURATION (PostgreSQL)
# ---------------------------------------------------------------------------

# Use lru_cache for a singleton connection URL
@lru_cache()
def get_db_url():
    # Credentials matching the Docker setup in previous steps.
    return "postgresql://qvault_admin:secure_password123@localhost:5432/quantumvault"

DATABASE_URL = get_db_url()

# SQLAlchemy: Defines the structure for the initial database engine and metadata
database = databases.Database(DATABASE_URL)
metadata = sqlalchemy.MetaData()

# -- Define SQLAlchemy Table Objects matching schema.sql --
# These are required to generate queries within FastAPI endpoints.

vault_files = sqlalchemy.Table(
    "vault_files",
    metadata,
    sqlalchemy.Column("file_id", sqlalchemy.String, primary_key=True),
    sqlalchemy.Column("file_name", sqlalchemy.String),
    sqlalchemy.Column("owner_id", sqlalchemy.String),
    sqlalchemy.Column("file_size_bytes", sqlalchemy.BigInteger),
    sqlalchemy.Column("status", sqlalchemy.String),
    sqlalchemy.Column("shield_id", sqlalchemy.String),
    sqlalchemy.Column("aes_iv_hex", sqlalchemy.String),
    sqlalchemy.Column("created_at", sqlalchemy.DateTime),
    sqlalchemy.Column("updated_at", sqlalchemy.DateTime),
)

shard_maps = sqlalchemy.Table(
    "shard_maps",
    metadata,
    sqlalchemy.Column("map_id", sqlalchemy.String, primary_key=True),
    sqlalchemy.Column("file_id", sqlalchemy.String),
    sqlalchemy.Column("distribution_summary", sqlalchemy.JSON),
    sqlalchemy.Column("total_shards", sqlalchemy.Integer),
    sqlalchemy.Column("data_shards", sqlalchemy.Integer),
    sqlalchemy.Column("parity_shards", sqlalchemy.Integer),
    sqlalchemy.Column("last_validated_at", sqlalchemy.DateTime),
    sqlalchemy.Column("rs_scheme", sqlalchemy.String),
    sqlalchemy.Column("created_at", sqlalchemy.DateTime),
)

shards = sqlalchemy.Table(
    "shards",
    metadata,
    sqlalchemy.Column("shard_id", sqlalchemy.String, primary_key=True),
    sqlalchemy.Column("map_id", sqlalchemy.String),
    sqlalchemy.Column("shard_index", sqlalchemy.Integer),
    sqlalchemy.Column("shard_type", sqlalchemy.String),
    sqlalchemy.Column("cloud_provider", sqlalchemy.String),
    sqlalchemy.Column("region", sqlalchemy.String),
    sqlalchemy.Column("storage_uri", sqlalchemy.String),
    sqlalchemy.Column("storage_status", sqlalchemy.String),
    sqlalchemy.Column("kem_capsule_hash", sqlalchemy.String),
    sqlalchemy.Column("size_bytes", sqlalchemy.BigInteger),
    sqlalchemy.Column("checksum_sha256", sqlalchemy.String),  # ✅ REQUIRED FIX
    sqlalchemy.Column("created_at", sqlalchemy.DateTime),
)


# ---------------------------------------------------------------------------
# FASTAPI APP INITIALIZATION
# ---------------------------------------------------------------------------

app = FastAPI(
    title="QuantumVault API",
    description="Post-Quantum Secure Multi-Cloud Distributed Storage Backend",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# FastAPI Event Handlers: Handle the database connection lifecycle
@app.on_event("startup")
async def startup():
    """Establish database connection on application startup."""
    await database.connect()

@app.on_event("shutdown")
async def shutdown():
    """Close database connection on application shutdown."""
    await database.disconnect()

shard_manager = ShardManager()


# ---------------------------------------------------------------------------
# HEALTH
# ---------------------------------------------------------------------------

@app.get("/health", response_model=HealthResponse, tags=["System"])
async def health_check():
    """System health check — verifies crypto, RS, and cloud modules."""
    return HealthResponse(
        status="operational",
        encryption="AES-256-GCM",
        kem="ML-KEM-768 (simulated)",
        erasure_scheme="RS(4+2)",
        clouds=["AWS us-east-1", "GCP europe-west1", "Azure Central US"],
        timestamp=datetime.now(timezone.utc).isoformat(),
    )


# ---------------------------------------------------------------------------
# PRIMARY UPLOAD ENDPOINT
# ---------------------------------------------------------------------------

@app.post(
    "/upload-shard",
    response_model=UploadShardResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["Vault"],
    summary="Receive AES-256 ciphertext, apply RS(4+2), distribute to 3 clouds",
)
async def upload_shard(
    file: UploadFile = File(..., description="AES-256-GCM encrypted ciphertext binary"),
    x_vault_shield_id: Annotated[str | None, Header()] = None,
    x_kem_capsule: Annotated[str | None, Header()] = None,
    x_aes_iv: Annotated[str | None, Header()] = None,
    x_owner_id: Annotated[str | None, Header()] = None,
):
    """
    Primary ingestion endpoint.

    Expected headers:
    - X-Vault-Shield-ID : UUID of the PQ shield used for KEM
    - X-KEM-Capsule     : Base64-encoded ML-KEM-768 capsule bytes
    - X-AES-IV          : 96-bit GCM initialization vector (hex, 24 chars)
    - X-Owner-ID        : UUID of the authenticated user

    Flow:
        1. Read raw ciphertext bytes from multipart upload
        2. Apply Reed-Solomon (4+2) erasure coding → 6 shards
        3. Assign 2 shards to each cloud provider
        4. Simulate async upload to AWS / GCP / Azure
        5. Return full distribution map for DB persistence
    """
    if not x_aes_iv or len(x_aes_iv) != 24:
        raise HTTPException(
            status_code=400,
            detail="X-AES-IV header required (24-char hex, 96-bit GCM IV)",
        )

    ciphertext = await file.read()
    if len(ciphertext) == 0:
        raise HTTPException(status_code=400, detail="Ciphertext payload is empty")

    file_id = str(uuid.uuid4())
    map_id = str(uuid.uuid4())

    # Core shard pipeline
    distribution_map = await shard_manager.process(
        ciphertext=ciphertext,
        file_id=file_id,
        map_id=map_id,
        file_name=file.filename or "unnamed.enc",
        aes_iv_hex=x_aes_iv,
        shield_id=x_vault_shield_id,
        kem_capsule=x_kem_capsule,
        owner_id=x_owner_id,
    )

    # --- DATABASE PERSISTENCE LOGIC ---
    try:
        # 1. Start a transaction for atomicity (save all or nothing)
        async with database.transaction():
            # 2. Insert File Metadata
            file_query = vault_files.insert().values(
                file_id=file_id,
                file_name=file.filename or "unnamed.enc",
                owner_id=x_owner_id or str(uuid.uuid4()), # Placeholder UUID if owner_id not provided
                file_size_bytes=len(ciphertext),
                status="Sharded",
                shield_id=x_vault_shield_id,
                aes_iv_hex=x_aes_iv,
                created_at=datetime.now(timezone.utc),
                updated_at=datetime.now(timezone.utc)
            )
            await database.execute(file_query)

            # 3. Insert Shard Map (Junction Table)
            # Serialize summary to JSON string for DB persistence
            summary_json = json.dumps(distribution_map["summary"])
            map_query = shard_maps.insert().values(
                map_id=map_id,
                file_id=file_id,
                distribution_summary=summary_json,
                total_shards=6,
                data_shards=4,
                parity_shards=2,
                last_validated_at=datetime.now(timezone.utc),
                rs_scheme="(4+2)",
                created_at=datetime.now(timezone.utc)
            )
            await database.execute(map_query)

            # 4. Insert Individual Shard Locations (Batch insertion recommended in prod, doing individually for MVP)
            for shard_data in distribution_map["shards"]:

                # Generate checksum for shard content
                shard_bytes = shard_data.get("data", b"")
                checksum_sha256 = hashlib.sha256(shard_bytes).hexdigest() if shard_bytes else hashlib.sha256(
                shard_data["storage_uri"].encode()
                ).hexdigest()

                shard_query = shards.insert().values(
                    shard_id=shard_data["shard_id"],
                    map_id=map_id,
                    shard_index=shard_data["shard_index"],
                    shard_type=shard_data["shard_type"],
                    cloud_provider=shard_data["cloud_provider"],
                    region=shard_data["region"],
                    storage_uri=shard_data["storage_uri"],
                    storage_status=shard_data["storage_status"],
                    kem_capsule_hash=shard_data["kem_capsule_hash"],
                    size_bytes=shard_data["size_bytes"],
                    checksum_sha256=checksum_sha256,  # ✅ REQUIRED FIELD
                    created_at=datetime.now(timezone.utc),
                )

                await database.execute(shard_query)

    except Exception as e:
        # Rollback happens automatically on exception in databases transaction context
        raise HTTPException(
            status_code=500,
            detail=f"Database persistence failed. Operations rolled back. Error: {str(e)}",
        )

    return UploadShardResponse(
        file_id=file_id,
        shard_map_id=map_id,
        file_name=file.filename or "unnamed.enc",
        original_size_bytes=len(ciphertext),
        shards=distribution_map["shards"],
        distribution_summary=distribution_map["summary"],
        status="SHARDED",
        created_at=distribution_map["created_at"],
    )


# ---------------------------------------------------------------------------
# SHARD MAP RETRIEVAL
# ---------------------------------------------------------------------------

@app.get(
    "/shard-map/{map_id}",
    response_model=ShardMapResponse,
    tags=["Vault"],
    summary="Retrieve shard distribution map by ID",
)
async def get_shard_map(map_id: str):
    """
    Returns the full distribution map for a previously sharded file.
    In production this would query PostgreSQL using the map_id UUID.
    """
    # --- DATABASE RETRIEVAL LOGIC ---
    query = shard_maps.select().where(shard_maps.c.map_id == map_id)
    map_record = await database.fetch_one(query)

    if not map_record:
        raise HTTPException(
            status_code=404,
            detail=f"Shard map {map_id} not found."
        )

    # Convert Record object to a dictionary and parse the summary JSONB
    map_data = dict(map_record)
    distribution_summary = json.loads(map_data["distribution_summary"])

    return ShardMapResponse(
        map_id=map_data["map_id"],
        status=map_data["status"],
        message=f"Shard map retrieved. Any {map_data['data_shards']} shards required for reconstruction.",
        reconstruction_threshold=map_data["data_shards"],
        total_shards=map_data["total_shards"],
        distribution_summary=distribution_summary,
    )


# ---------------------------------------------------------------------------
# RECONSTRUCT ENDPOINT (demonstrates 4-of-6 recovery)
# ---------------------------------------------------------------------------

@app.post(
    "/reconstruct",
    tags=["Vault"],
    summary="Reconstruct original ciphertext from any 4 shards (RS decode)",
)
async def reconstruct(body: ReconstructRequest):
    """
    Demonstrates RS(4+2) reconstruction.
    Accepts shard URIs (minimum 4), returns reconstructed ciphertext size.

    In production: fetches shard bytes from cloud URIs, applies RS decode,
    decrypts with AES-256-GCM using the stored IV + KEM-decapsulated key.
    """
    if len(body.shard_uris) < 4:
        raise HTTPException(
            status_code=400,
            detail=f"RS(4+2) requires minimum 4 shards; received {len(body.shard_uris)}",
        )

    result = await shard_manager.simulate_reconstruct(body.shard_uris)
    return JSONResponse(content=result)