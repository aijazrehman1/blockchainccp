// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

/// @title  DegreeChain — Blockchain Degree Attestation
/// @notice Deploy on Remix IDE (Injected Provider – MetaMask) or JavaScript VM
/// @dev    Roles: Owner (deployer) = super-admin; University Admins can be added by owner;
///         Verifiers pay a small fee to query records.

contract DegreeAttestation {

    // ─── OWNER ────────────────────────────────────────────────────────────────
    address public owner;

    modifier onlyOwner() {
        require(msg.sender == owner, "Not owner");
        _;
    }

    // ─── ROLES ────────────────────────────────────────────────────────────────
    mapping(address => bool) public isAdmin;       // university admins
    mapping(address => bool) public isVerifier;    // paid verifiers

    event AdminAdded(address indexed admin);
    event AdminRevoked(address indexed admin);
    event VerifierAdded(address indexed verifier);

    modifier onlyAdmin() {
        require(isAdmin[msg.sender] || msg.sender == owner, "Not admin");
        _;
    }

    // ─── DEGREE RECORD ────────────────────────────────────────────────────────
    struct DegreeRecord {
        uint256 id;
        string  studentName;
        string  rollNumber;
        string  degreeName;
        string  institution;
        string  cgpa;
        uint16  graduationYear;
        bytes32 documentHash;   // SHA-256 of degree document (bytes32)
        string  ipfsCid;        // optional IPFS CID of scanned document
        address attestedBy;     // admin who approved
        uint256 attestedAt;     // block timestamp
        bool    revoked;
    }

    uint256 private _nextId = 1;

    // rollNumber => DegreeRecord (primary index)
    mapping(string => DegreeRecord) private _recordByRoll;

    // documentHash => rollNumber (hash lookup)
    mapping(bytes32 => string) private _rollByHash;

    // list of all roll numbers for enumeration
    string[] private _allRolls;

    // ─── EVENTS ───────────────────────────────────────────────────────────────
    event DegreeAttested(
        uint256 indexed id,
        string  rollNumber,
        string  studentName,
        bytes32 documentHash,
        address attestedBy,
        uint256 timestamp
    );

    event DegreeRevoked(
        uint256 indexed id,
        string  rollNumber,
        address revokedBy,
        uint256 timestamp
    );

    // ─── PAYMENT SETTINGS ─────────────────────────────────────────────────────
    uint256 public attestationFee = 0.001 ether;   // fee per attestation (student pays)
    uint256 public verificationFee = 0.0005 ether; // fee per on-chain verification query

    event FeesWithdrawn(address to, uint256 amount);

    // ─── CONSTRUCTOR ──────────────────────────────────────────────────────────
    constructor() {
        owner    = msg.sender;
        isAdmin[msg.sender] = true;   // owner is also an admin
    }

    // ─── ADMIN MANAGEMENT ─────────────────────────────────────────────────────

    /// @notice Owner adds a new university admin
    function addAdmin(address _admin) external onlyOwner {
        isAdmin[_admin] = true;
        emit AdminAdded(_admin);
    }

    /// @notice Owner revokes admin rights
    function revokeAdmin(address _admin) external onlyOwner {
        isAdmin[_admin] = false;
        emit AdminRevoked(_admin);
    }

    // ─── ATTEST DEGREE ────────────────────────────────────────────────────────

    /**
     * @notice  Admin attests (approves) a degree and stores it on-chain.
     * @param   _studentName     Full name of student
     * @param   _rollNumber      Unique roll / registration number
     * @param   _degreeName      e.g. "BS Computer Science"
     * @param   _institution     e.g. "University of Karachi"
     * @param   _cgpa            e.g. "3.75"
     * @param   _graduationYear  e.g. 2024
     * @param   _documentHash    keccak256 / SHA-256 hash of the degree document
     * @param   _ipfsCid         (optional) IPFS CID – pass "" if not used
     */
    function attestDegree(
        string  calldata _studentName,
        string  calldata _rollNumber,
        string  calldata _degreeName,
        string  calldata _institution,
        string  calldata _cgpa,
        uint16           _graduationYear,
        bytes32          _documentHash,
        string  calldata _ipfsCid
    ) external onlyAdmin {
        // Prevent duplicate roll numbers
        require(
            _recordByRoll[_rollNumber].attestedAt == 0,
            "Roll number already attested"
        );
        // Prevent duplicate document hash
        require(
            bytes(_rollByHash[_documentHash]).length == 0,
            "Document hash already attested"
        );
        require(bytes(_rollNumber).length > 0,   "Roll number required");
        require(bytes(_studentName).length > 0,  "Student name required");
        require(_documentHash != bytes32(0),     "Document hash required");

        uint256 id = _nextId++;

        DegreeRecord memory rec = DegreeRecord({
            id:             id,
            studentName:    _studentName,
            rollNumber:     _rollNumber,
            degreeName:     _degreeName,
            institution:    _institution,
            cgpa:           _cgpa,
            graduationYear: _graduationYear,
            documentHash:   _documentHash,
            ipfsCid:        _ipfsCid,
            attestedBy:     msg.sender,
            attestedAt:     block.timestamp,
            revoked:        false
        });

        _recordByRoll[_rollNumber] = rec;
        _rollByHash[_documentHash] = _rollNumber;
        _allRolls.push(_rollNumber);

        emit DegreeAttested(id, _rollNumber, _studentName, _documentHash, msg.sender, block.timestamp);
    }

    // ─── REVOKE DEGREE ────────────────────────────────────────────────────────

    /// @notice Admin can revoke an attested degree (marks it invalid)
    function revokeDegree(string calldata _rollNumber) external onlyAdmin {
        DegreeRecord storage rec = _recordByRoll[_rollNumber];
        require(rec.attestedAt != 0, "Record not found");
        require(!rec.revoked,        "Already revoked");
        rec.revoked = true;
        emit DegreeRevoked(rec.id, _rollNumber, msg.sender, block.timestamp);
    }

    // ─── VERIFY BY ROLL NUMBER ────────────────────────────────────────────────

    /**
     * @notice  Public verification by roll number (free view call from backend/UI).
     * @return  found      Whether a record exists
     * @return  valid      True if found AND not revoked
     * @return  studentName
     * @return  degreeName
     * @return  institution
     * @return  cgpa
     * @return  graduationYear
     * @return  documentHash
     * @return  attestedAt  Unix timestamp of attestation
     */
    function verifyByRoll(string calldata _rollNumber)
        external
        view
        returns (
            bool    found,
            bool    valid,
            string  memory studentName,
            string  memory degreeName,
            string  memory institution,
            string  memory cgpa,
            uint16  graduationYear,
            bytes32 documentHash,
            uint256 attestedAt
        )
    {
        DegreeRecord storage rec = _recordByRoll[_rollNumber];
        if (rec.attestedAt == 0) {
            return (false, false, "", "", "", "", 0, bytes32(0), 0);
        }
        return (
            true,
            !rec.revoked,
            rec.studentName,
            rec.degreeName,
            rec.institution,
            rec.cgpa,
            rec.graduationYear,
            rec.documentHash,
            rec.attestedAt
        );
    }

    // ─── VERIFY BY DOCUMENT HASH ──────────────────────────────────────────────

    /**
     * @notice  Verify using the SHA-256 hash of the scanned document.
     *          Useful when an employer has the PDF and wants to prove authenticity.
     */
    function verifyByHash(bytes32 _documentHash)
        external
        view
        returns (
            bool    found,
            bool    valid,
            string  memory rollNumber,
            string  memory studentName,
            string  memory degreeName,
            string  memory institution,
            uint256 attestedAt
        )
    {
        string storage roll = _rollByHash[_documentHash];
        if (bytes(roll).length == 0) {
            return (false, false, "", "", "", "", 0);
        }
        DegreeRecord storage rec = _recordByRoll[roll];
        return (
            true,
            !rec.revoked,
            roll,
            rec.studentName,
            rec.degreeName,
            rec.institution,
            rec.attestedAt
        );
    }

    // ─── GET FULL RECORD ──────────────────────────────────────────────────────

    /// @notice Admin or owner retrieves the full record for a given roll number
    function getRecord(string calldata _rollNumber)
        external
        view
        onlyAdmin
        returns (DegreeRecord memory)
    {
        require(_recordByRoll[_rollNumber].attestedAt != 0, "Record not found");
        return _recordByRoll[_rollNumber];
    }

    // ─── TOTAL COUNT ──────────────────────────────────────────────────────────

    /// @notice Returns total number of attested degrees
    function totalAttested() external view returns (uint256) {
        return _allRolls.length;
    }

    // ─── FEE MANAGEMENT ───────────────────────────────────────────────────────

    /// @notice Owner updates the attestation fee
    function setAttestationFee(uint256 _fee) external onlyOwner {
        attestationFee = _fee;
    }

    /// @notice Owner updates the verification fee
    function setVerificationFee(uint256 _fee) external onlyOwner {
        verificationFee = _fee;
    }

    /// @notice Owner withdraws accumulated fees
    function withdrawFees() external onlyOwner {
        uint256 bal = address(this).balance;
        require(bal > 0, "Nothing to withdraw");
        payable(owner).transfer(bal);
        emit FeesWithdrawn(owner, bal);
    }

    /// @notice Accept ETH payments (attestation / verification fees)
    receive() external payable {}
    fallback() external payable {}
}
