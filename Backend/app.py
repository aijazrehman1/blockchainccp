import os
import json
import hashlib
import sqlite3
import tempfile
import datetime
import threading
from pathlib import Path

from dotenv import load_dotenv
load_dotenv()

from flask import Flask, request, jsonify, g
from flask_cors import CORS
from flask_jwt_extended import (
    JWTManager, create_access_token,
    jwt_required, get_jwt_identity
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

# ── Optional: OCR & PDF support ──────────────────────────────────────────────
try:
    import pytesseract
    from PIL import Image
    from pdf2image import convert_from_path
    OCR_AVAILABLE = True
except ImportError:
    OCR_AVAILABLE = False
    print("⚠  pytesseract / Pillow / pdf2image not installed — OCR disabled")

# ── Optional: Web3 / blockchain ───────────────────────────────────────────────
try:
    from web3 import Web3
    from web3.middleware import geth_poa_middleware
    BLOCKCHAIN_AVAILABLE = True
except ImportError:
    BLOCKCHAIN_AVAILABLE = False
    print("⚠  web3 not installed — blockchain features disabled")

# ─── APP SETUP ───────────────────────────────────────────────────────────────
app = Flask(__name__)
CORS(app, resources={r"/api/*": {"origins": "*"}})

app.config["SECRET_KEY"]           = os.getenv("SECRET_KEY", "dev-secret-change-me")
app.config["JWT_SECRET_KEY"]       = os.getenv("JWT_SECRET", "jwt-secret-change-me")
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = datetime.timedelta(hours=8)
app.config["UPLOAD_FOLDER"]        = Path("uploads")
app.config["MAX_CONTENT_LENGTH"]   = 10 * 1024 * 1024   # 10 MB

app.config["UPLOAD_FOLDER"].mkdir(exist_ok=True)

jwt = JWTManager(app)

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "pdf"}

# ─── DATABASE ─────────────────────────────────────────────────────────────────
DB_PATH = "degreechain.db"
_db_lock = threading.Lock()

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH, check_same_thread=False)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()

def init_db():
    with sqlite3.connect(DB_PATH) as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            email       TEXT UNIQUE NOT NULL,
            password    TEXT NOT NULL,
            first_name  TEXT,
            last_name   TEXT,
            roll_number TEXT,
            role        TEXT DEFAULT 'student',   -- student | admin | verifier
            created_at  TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS submissions (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id         INTEGER NOT NULL,
            student_name    TEXT NOT NULL,
            roll_number     TEXT NOT NULL,
            degree_name     TEXT NOT NULL,
            institution     TEXT NOT NULL,
            cgpa            TEXT,
            graduation_year INTEGER,
            document_hash   TEXT,           -- hex SHA-256
            ipfs_cid        TEXT,
            filename        TEXT,
            ocr_text        TEXT,
            payment_method  TEXT,
            payment_ref     TEXT,
            payment_amount  REAL,
            status          TEXT DEFAULT 'pending',  -- pending | approved | rejected
            rejection_reason TEXT,
            tx_hash         TEXT,           -- blockchain tx hash after approval
            block_number    INTEGER,
            attested_at     TEXT,
            created_at      TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS blockchain_log (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            submission_id INTEGER,
            event_type  TEXT,    -- attested | revoked
            tx_hash     TEXT,
            block_number INTEGER,
            gas_used    INTEGER,
            created_at  TEXT DEFAULT CURRENT_TIMESTAMP
        );
        """)

        # Seed demo accounts (only if users table is empty)
        count = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if count == 0:
            db.execute(
                "INSERT INTO users (email,password,first_name,last_name,roll_number,role) VALUES (?,?,?,?,?,?)",
                ("student@test.com", generate_password_hash("student123"),
                 "Ali", "Hassan", "BCS-2021-0143", "student")
            )
            db.execute(
                "INSERT INTO users (email,password,first_name,last_name,role) VALUES (?,?,?,?,?)",
                ("admin@university.edu", generate_password_hash("admin123"),
                 "Dr. Fatima", "Khan", "admin")
            )
            db.execute(
                "INSERT INTO users (email,password,first_name,last_name,role) VALUES (?,?,?,?,?)",
                ("verifier@company.com", generate_password_hash("verifier123"),
                 "John", "Employer", "verifier")
            )
            db.commit()
    print("✅ Database initialised")

# ─── BLOCKCHAIN ───────────────────────────────────────────────────────────────
# Paste the ABI generated by Remix after compiling DegreeAttestation.sol
CONTRACT_ABI = json.loads("""[
  {"inputs":[],"stateMutability":"nonpayable","type":"constructor"},
  {"inputs":[{"internalType":"address","name":"_admin","type":"address"}],"name":"addAdmin","outputs":[],"stateMutability":"nonpayable","type":"function"},
  {"inputs":[
    {"internalType":"string","name":"_studentName","type":"string"},
    {"internalType":"string","name":"_rollNumber","type":"string"},
    {"internalType":"string","name":"_degreeName","type":"string"},
    {"internalType":"string","name":"_institution","type":"string"},
    {"internalType":"string","name":"_cgpa","type":"string"},
    {"internalType":"uint16","name":"_graduationYear","type":"uint16"},
    {"internalType":"bytes32","name":"_documentHash","type":"bytes32"},
    {"internalType":"string","name":"_ipfsCid","type":"string"}
  ],"name":"attestDegree","outputs":[],"stateMutability":"nonpayable","type":"function"},
  {"inputs":[{"internalType":"string","name":"_rollNumber","type":"string"}],"name":"verifyByRoll","outputs":[
    {"internalType":"bool","name":"found","type":"bool"},
    {"internalType":"bool","name":"valid","type":"bool"},
    {"internalType":"string","name":"studentName","type":"string"},
    {"internalType":"string","name":"degreeName","type":"string"},
    {"internalType":"string","name":"institution","type":"string"},
    {"internalType":"string","name":"cgpa","type":"string"},
    {"internalType":"uint16","name":"graduationYear","type":"uint16"},
    {"internalType":"bytes32","name":"documentHash","type":"bytes32"},
    {"internalType":"uint256","name":"attestedAt","type":"uint256"}
  ],"stateMutability":"view","type":"function"},
  {"inputs":[{"internalType":"bytes32","name":"_documentHash","type":"bytes32"}],"name":"verifyByHash","outputs":[
    {"internalType":"bool","name":"found","type":"bool"},
    {"internalType":"bool","name":"valid","type":"bool"},
    {"internalType":"string","name":"rollNumber","type":"string"},
    {"internalType":"string","name":"studentName","type":"string"},
    {"internalType":"string","name":"degreeName","type":"string"},
    {"internalType":"string","name":"institution","type":"string"},
    {"internalType":"uint256","name":"attestedAt","type":"uint256"}
  ],"stateMutability":"view","type":"function"},
  {"inputs":[{"internalType":"string","name":"_rollNumber","type":"string"}],"name":"revokeDegree","outputs":[],"stateMutability":"nonpayable","type":"function"},
  {"inputs":[],"name":"totalAttested","outputs":[{"internalType":"uint256","name":"","type":"uint256"}],"stateMutability":"view","type":"function"},
  {"inputs":[],"name":"owner","outputs":[{"internalType":"address","name":"","type":"address"}],"stateMutability":"view","type":"function"}
]""")

def get_web3():
    """Returns (w3, contract) or (None, None) if not configured."""
    rpc    = os.getenv("RPC_URL", "")
    addr   = os.getenv("CONTRACT_ADDRESS", "")
    if not BLOCKCHAIN_AVAILABLE or not rpc or not addr:
        return None, None
    try:
        w3 = Web3(Web3.HTTPProvider(rpc))
        w3.middleware_onion.inject(geth_poa_middleware, layer=0)
        contract = w3.eth.contract(
            address=Web3.to_checksum_address(addr),
            abi=CONTRACT_ABI
        )
        return w3, contract
    except Exception as e:
        print(f"⚠  Web3 init error: {e}")
        return None, None

def send_attest_tx(submission: dict) -> dict:
    """
    Calls attestDegree() on-chain from the admin wallet.
    Returns {"tx_hash": "0x...", "block_number": N} or {"error": "..."}
    """
    w3, contract = get_web3()
    if not w3:
        return {"error": "Blockchain not configured"}

    admin_key = os.getenv("ADMIN_PRIVATE_KEY", "")
    if not admin_key:
        return {"error": "ADMIN_PRIVATE_KEY not set"}

    acct     = w3.eth.account.from_key(admin_key)
    doc_hash = bytes.fromhex(submission["document_hash"].lstrip("0x"))
    doc_hash = doc_hash.ljust(32, b"\x00")[:32]   # pad / truncate to bytes32

    try:
        tx = contract.functions.attestDegree(
            submission["student_name"],
            submission["roll_number"],
            submission["degree_name"],
            submission["institution"],
            submission.get("cgpa", ""),
            int(submission.get("graduation_year") or 0),
            doc_hash,
            submission.get("ipfs_cid", "")
        ).build_transaction({
            "from":  acct.address,
            "nonce": w3.eth.get_transaction_count(acct.address),
            "gas":   300_000,
            "gasPrice": w3.eth.gas_price,
        })
        signed  = w3.eth.account.sign_transaction(tx, private_key=admin_key)
        tx_hash = w3.eth.send_raw_transaction(signed.rawTransaction)
        receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=120)
        return {
            "tx_hash":     receipt.transactionHash.hex(),
            "block_number": receipt.blockNumber,
            "gas_used":    receipt.gasUsed,
        }
    except Exception as e:
        return {"error": str(e)}

# ─── HELPERS ──────────────────────────────────────────────────────────────────

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

def sha256_file(filepath: str) -> str:
    """Returns lowercase hex SHA-256 of the file at filepath."""
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()

def sha256_string(data: str) -> str:
    return hashlib.sha256(data.encode()).hexdigest()

def extract_text_ocr(filepath: str) -> str:
    """Run Tesseract OCR on image or PDF and return extracted text."""
    if not OCR_AVAILABLE:
        return ""
    ext = filepath.rsplit(".", 1)[-1].lower()
    try:
        if ext == "pdf":
            images = convert_from_path(filepath, dpi=200)
            return "\n".join(pytesseract.image_to_string(img) for img in images)
        else:
            img = Image.open(filepath)
            return pytesseract.image_to_string(img)
    except Exception as e:
        return f"OCR error: {e}"

def row_to_dict(row):
    return dict(row) if row else None

# ─── AUTH ENDPOINTS ───────────────────────────────────────────────────────────

@app.post("/api/auth/register")
def register():
    data = request.get_json(force=True)
    required = ["email", "password", "first_name", "last_name"]
    for f in required:
        if not data.get(f):
            return jsonify(error=f"{f} is required"), 400

    db = get_db()
    if db.execute("SELECT id FROM users WHERE email=?", (data["email"],)).fetchone():
        return jsonify(error="Email already registered"), 409

    pw_hash = generate_password_hash(data["password"])
    db.execute(
        "INSERT INTO users (email,password,first_name,last_name,roll_number,role) VALUES (?,?,?,?,?,?)",
        (data["email"].lower().strip(), pw_hash,
         data["first_name"], data["last_name"],
         data.get("roll_number", ""), "student")
    )
    db.commit()
    return jsonify(message="Registered successfully"), 201


@app.post("/api/auth/login")
def login():
    data  = request.get_json(force=True)
    email = (data.get("email") or "").lower().strip()
    pw    = data.get("password", "")

    db   = get_db()
    user = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()

    if not user or not check_password_hash(user["password"], pw):
        return jsonify(error="Invalid email or password"), 401

    token = create_access_token(identity=str(user["id"]))
    return jsonify(
        token=token,
        user={
            "id":         user["id"],
            "email":      user["email"],
            "first_name": user["first_name"],
            "last_name":  user["last_name"],
            "role":       user["role"],
            "roll_number": user["roll_number"],
        }
    )


@app.get("/api/auth/me")
@jwt_required()
def me():
    user_id = int(get_jwt_identity())
    db   = get_db()
    user = db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    if not user:
        return jsonify(error="User not found"), 404
    return jsonify(row_to_dict(user))

# ─── STUDENT ENDPOINTS ────────────────────────────────────────────────────────

@app.post("/api/student/submit")
@jwt_required()
def student_submit():
    """
    Multipart form-data:
      Fields: student_name, roll_number, degree_name, institution,
              cgpa, graduation_year, payment_method, payment_ref
      File:   document  (image or PDF of degree certificate)
    """
    user_id = int(get_jwt_identity())
    db      = get_db()

    # Enforce one submission per student
    existing = db.execute(
        "SELECT id FROM submissions WHERE user_id=? AND status != 'rejected'",
        (user_id,)
    ).fetchone()
    if existing:
        return jsonify(error="You already have an active submission"), 409

    # Validate required text fields
    fields = ["student_name", "roll_number", "degree_name", "institution"]
    data   = request.form
    for f in fields:
        if not data.get(f):
            return jsonify(error=f"{f} is required"), 400

    # Handle file upload
    doc_hash = ""
    filename  = ""
    ocr_text  = ""

    if "document" in request.files:
        file = request.files["document"]
        if file.filename and allowed_file(file.filename):
            filename = secure_filename(file.filename)
            save_path = app.config["UPLOAD_FOLDER"] / f"{user_id}_{filename}"
            file.save(str(save_path))
            doc_hash = sha256_file(str(save_path))
            ocr_text = extract_text_ocr(str(save_path))
        else:
            return jsonify(error="Invalid file type. Allowed: png, jpg, jpeg, pdf"), 400
    else:
        # If no file, hash the concatenated fields (fallback)
        raw = f"{data['student_name']}|{data['roll_number']}|{data['degree_name']}|{data['institution']}"
        doc_hash = sha256_string(raw)

    db.execute(
        """INSERT INTO submissions
           (user_id, student_name, roll_number, degree_name, institution,
            cgpa, graduation_year, document_hash, filename, ocr_text,
            payment_method, payment_ref, payment_amount, status)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            user_id,
            data["student_name"],
            data["roll_number"],
            data["degree_name"],
            data["institution"],
            data.get("cgpa", ""),
            int(data.get("graduation_year") or 0),
            doc_hash,
            filename,
            ocr_text,
            data.get("payment_method", ""),
            data.get("payment_ref", ""),
            float(data.get("payment_amount") or 2500),
            "pending"
        )
    )
    db.commit()
    return jsonify(message="Submission received", document_hash="0x" + doc_hash), 201


@app.get("/api/student/status")
@jwt_required()
def student_status():
    user_id = int(get_jwt_identity())
    db  = get_db()
    sub = db.execute(
        "SELECT * FROM submissions WHERE user_id=? ORDER BY created_at DESC LIMIT 1",
        (user_id,)
    ).fetchone()
    if not sub:
        return jsonify(status=None), 200
    return jsonify(row_to_dict(sub))

# ─── ADMIN ENDPOINTS ──────────────────────────────────────────────────────────

def require_admin():
    user_id = int(get_jwt_identity())
    db   = get_db()
    user = db.execute("SELECT role FROM users WHERE id=?", (user_id,)).fetchone()
    if not user or user["role"] != "admin":
        return None, jsonify(error="Admin access required"), 403
    return user_id, None, None


@app.get("/api/admin/submissions")
@jwt_required()
def admin_list_submissions():
    user_id = int(get_jwt_identity())
    db   = get_db()
    user = db.execute("SELECT role FROM users WHERE id=?", (user_id,)).fetchone()
    if not user or user["role"] != "admin":
        return jsonify(error="Admin only"), 403

    status = request.args.get("status", "")   # pending | approved | rejected | ""
    if status:
        rows = db.execute(
            "SELECT * FROM submissions WHERE status=? ORDER BY created_at DESC", (status,)
        ).fetchall()
    else:
        rows = db.execute(
            "SELECT * FROM submissions ORDER BY created_at DESC"
        ).fetchall()

    return jsonify(submissions=[row_to_dict(r) for r in rows])


@app.post("/api/admin/approve/<int:sub_id>")
@jwt_required()
def admin_approve(sub_id):
    user_id = int(get_jwt_identity())
    db   = get_db()
    user = db.execute("SELECT role FROM users WHERE id=?", (user_id,)).fetchone()
    if not user or user["role"] != "admin":
        return jsonify(error="Admin only"), 403

    sub = db.execute("SELECT * FROM submissions WHERE id=?", (sub_id,)).fetchone()
    if not sub:
        return jsonify(error="Submission not found"), 404
    if sub["status"] != "pending":
        return jsonify(error=f"Cannot approve a submission with status '{sub['status']}'"), 400

    # Push to blockchain
    result = send_attest_tx(dict(sub))

    now = datetime.datetime.utcnow().isoformat()

    if "error" in result:
        # Blockchain failed but we still mark approved in DB (off-chain fallback)
        db.execute(
            "UPDATE submissions SET status='approved', attested_at=? WHERE id=?",
            (now, sub_id)
        )
        db.commit()
        return jsonify(
            message="Approved (off-chain — blockchain error)",
            blockchain_error=result["error"]
        ), 200

    # Success
    db.execute(
        """UPDATE submissions
           SET status='approved', attested_at=?, tx_hash=?, block_number=?
           WHERE id=?""",
        (now, result["tx_hash"], result["block_number"], sub_id)
    )
    db.execute(
        """INSERT INTO blockchain_log (submission_id, event_type, tx_hash, block_number, gas_used)
           VALUES (?,?,?,?,?)""",
        (sub_id, "attested", result["tx_hash"], result["block_number"], result.get("gas_used"))
    )
    db.commit()
    return jsonify(
        message="Degree attested on blockchain",
        tx_hash=result["tx_hash"],
        block_number=result["block_number"]
    )


@app.post("/api/admin/reject/<int:sub_id>")
@jwt_required()
def admin_reject(sub_id):
    user_id = int(get_jwt_identity())
    db   = get_db()
    user = db.execute("SELECT role FROM users WHERE id=?", (user_id,)).fetchone()
    if not user or user["role"] != "admin":
        return jsonify(error="Admin only"), 403

    data   = request.get_json(force=True)
    reason = data.get("reason", "Does not meet requirements")

    db.execute(
        "UPDATE submissions SET status='rejected', rejection_reason=? WHERE id=?",
        (reason, sub_id)
    )
    db.commit()
    return jsonify(message="Submission rejected")


@app.post("/api/admin/revoke/<string:roll_number>")
@jwt_required()
def admin_revoke(roll_number):
    user_id = int(get_jwt_identity())
    db   = get_db()
    user = db.execute("SELECT role FROM users WHERE id=?", (user_id,)).fetchone()
    if not user or user["role"] != "admin":
        return jsonify(error="Admin only"), 403

    w3, contract = get_web3()
    if not w3:
        return jsonify(error="Blockchain not configured"), 503

    admin_key = os.getenv("ADMIN_PRIVATE_KEY", "")
    acct      = w3.eth.account.from_key(admin_key)
    try:
        tx = contract.functions.revokeDegree(roll_number).build_transaction({
            "from":     acct.address,
            "nonce":    w3.eth.get_transaction_count(acct.address),
            "gas":      150_000,
            "gasPrice": w3.eth.gas_price,
        })
        signed  = w3.eth.account.sign_transaction(tx, private_key=admin_key)
        tx_hash = w3.eth.send_raw_transaction(signed.rawTransaction)
        receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=60)
        db.execute(
            "UPDATE submissions SET status='rejected', rejection_reason='Revoked on-chain' WHERE roll_number=?",
            (roll_number,)
        )
        db.commit()
        return jsonify(message="Degree revoked on blockchain", tx_hash=receipt.transactionHash.hex())
    except Exception as e:
        return jsonify(error=str(e)), 500


@app.get("/api/admin/stats")
@jwt_required()
def admin_stats():
    user_id = int(get_jwt_identity())
    db   = get_db()
    user = db.execute("SELECT role FROM users WHERE id=?", (user_id,)).fetchone()
    if not user or user["role"] != "admin":
        return jsonify(error="Admin only"), 403

    pending  = db.execute("SELECT COUNT(*) FROM submissions WHERE status='pending'").fetchone()[0]
    approved = db.execute("SELECT COUNT(*) FROM submissions WHERE status='approved'").fetchone()[0]
    rejected = db.execute("SELECT COUNT(*) FROM submissions WHERE status='rejected'").fetchone()[0]
    total    = db.execute("SELECT COUNT(*) FROM submissions").fetchone()[0]

    # On-chain count
    _, contract = get_web3()
    on_chain = 0
    if contract:
        try:
            on_chain = contract.functions.totalAttested().call()
        except Exception:
            pass

    return jsonify(pending=pending, approved=approved, rejected=rejected,
                   total=total, on_chain=on_chain)

# ─── VERIFICATION ENDPOINTS ───────────────────────────────────────────────────

@app.get("/api/verify/roll/<string:roll_number>")
def verify_by_roll(roll_number):
    """
    Public endpoint — tries blockchain first, falls back to DB.
    """
    # 1. Try blockchain
    _, contract = get_web3()
    if contract:
        try:
            result = contract.functions.verifyByRoll(roll_number).call()
            found, valid, name, deg, inst, cgpa, year, doc_hash, ts = result
            if found:
                return jsonify(
                    source      = "blockchain",
                    found       = True,
                    valid       = valid,
                    student_name= name,
                    degree_name = deg,
                    institution = inst,
                    cgpa        = cgpa,
                    graduation_year = year,
                    document_hash   = "0x" + doc_hash.hex(),
                    attested_at = ts,
                )
        except Exception as e:
            print(f"Blockchain verify error: {e}")

    # 2. Fallback to local DB
    db  = get_db()
    sub = db.execute(
        "SELECT * FROM submissions WHERE roll_number=? AND status='approved'",
        (roll_number,)
    ).fetchone()
    if sub:
        s = row_to_dict(sub)
        return jsonify(
            source       = "database",
            found        = True,
            valid        = True,
            student_name = s["student_name"],
            degree_name  = s["degree_name"],
            institution  = s["institution"],
            cgpa         = s.get("cgpa"),
            graduation_year = s.get("graduation_year"),
            document_hash   = "0x" + (s.get("document_hash") or ""),
            attested_at     = s.get("attested_at"),
        )

    return jsonify(found=False, valid=False,
                   message=f"No attested record found for roll number: {roll_number}"), 404


@app.get("/api/verify/hash/<string:doc_hash>")
def verify_by_hash(doc_hash):
    """
    Verify a degree by its SHA-256 document hash.
    doc_hash should be the hex string (with or without 0x prefix).
    """
    hex_hash = doc_hash.lstrip("0x").lower()

    # 1. Blockchain
    _, contract = get_web3()
    if contract:
        try:
            b32 = bytes.fromhex(hex_hash.ljust(64, "0")[:64])
            result = contract.functions.verifyByHash(b32).call()
            found, valid, roll, name, deg, inst, ts = result
            if found:
                return jsonify(
                    source       = "blockchain",
                    found        = True,
                    valid        = valid,
                    roll_number  = roll,
                    student_name = name,
                    degree_name  = deg,
                    institution  = inst,
                    attested_at  = ts,
                )
        except Exception as e:
            print(f"Hash verify blockchain error: {e}")

    # 2. DB fallback
    db  = get_db()
    sub = db.execute(
        "SELECT * FROM submissions WHERE document_hash=? AND status='approved'",
        (hex_hash,)
    ).fetchone()
    if sub:
        s = row_to_dict(sub)
        return jsonify(
            source       = "database",
            found        = True,
            valid        = True,
            roll_number  = s["roll_number"],
            student_name = s["student_name"],
            degree_name  = s["degree_name"],
            institution  = s["institution"],
            attested_at  = s.get("attested_at"),
        )

    return jsonify(found=False, valid=False,
                   message="No attested record found for this document hash"), 404

# ─── OCR ENDPOINT ─────────────────────────────────────────────────────────────

@app.post("/api/ocr/extract")
@jwt_required()
def ocr_extract():
    """Upload a degree image/PDF — returns extracted OCR text and SHA-256 hash."""
    if not OCR_AVAILABLE:
        return jsonify(error="OCR not available on this server"), 503
    if "document" not in request.files:
        return jsonify(error="No file uploaded"), 400

    file = request.files["document"]
    if not file.filename or not allowed_file(file.filename):
        return jsonify(error="Invalid file type"), 400

    with tempfile.NamedTemporaryFile(
        suffix="." + file.filename.rsplit(".", 1)[-1], delete=False
    ) as tmp:
        file.save(tmp.name)
        text     = extract_text_ocr(tmp.name)
        doc_hash = sha256_file(tmp.name)
        os.unlink(tmp.name)

    return jsonify(ocr_text=text, document_hash="0x" + doc_hash)

# ─── BLOCKCHAIN STATUS ────────────────────────────────────────────────────────

@app.get("/api/blockchain/status")
def blockchain_status():
    w3, contract = get_web3()
    if not w3:
        return jsonify(connected=False, message="Blockchain not configured")
    try:
        block   = w3.eth.block_number
        total   = contract.functions.totalAttested().call()
        chain_id = w3.eth.chain_id
        return jsonify(
            connected    = True,
            block_number = block,
            chain_id     = chain_id,
            total_attested = total,
            contract_address = os.getenv("CONTRACT_ADDRESS", ""),
        )
    except Exception as e:
        return jsonify(connected=False, error=str(e))

# ─── HEALTH CHECK ─────────────────────────────────────────────────────────────

@app.get("/api/health")
def health():
    return jsonify(
        status           = "ok",
        ocr_available    = OCR_AVAILABLE,
        blockchain_available = BLOCKCHAIN_AVAILABLE,
        timestamp        = datetime.datetime.utcnow().isoformat()
    )

# ─── ENTRY POINT ──────────────────────────────────────────────────────────────

if __name__ == "__main__":
    init_db()
    print("🚀 DegreeChain backend running on http://localhost:5000")
    app.run(debug=True, port=5000)
