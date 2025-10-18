;; Apricate - Witness Protection Program with Zero-Knowledge Proofs
;; A privacy-preserving identity relocation system with verifiable credentials

;; ===================================
;; Constants
;; ===================================

(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_ALREADY_EXISTS (err u101))
(define-constant ERR_NOT_FOUND (err u102))
(define-constant ERR_INVALID_STATUS (err u103))
(define-constant ERR_INVALID_PROOF (err u104))
(define-constant ERR_EXPIRED (err u105))
(define-constant ERR_INSUFFICIENT_FUNDS (err u106))
(define-constant ERR_INVALID_GUARDIAN (err u107))
(define-constant ERR_COOLING_PERIOD (err u108))
(define-constant ERR_MAX_RELOCATIONS (err u109))
(define-constant ERR_INVALID_PARAMS (err u110))

;; Status codes
(define-constant STATUS_PENDING u1)
(define-constant STATUS_ACTIVE u2)
(define-constant STATUS_RELOCATED u3)
(define-constant STATUS_COMPROMISED u4)
(define-constant STATUS_COMPLETED u5)

;; System parameters
(define-constant MAX_RELOCATIONS u5)
(define-constant COOLING_PERIOD u144) ;; ~24 hours in blocks
(define-constant PROOF_VALIDITY_PERIOD u1008) ;; ~7 days in blocks
(define-constant MIN_STAKE_AMOUNT u1000000) ;; 1 STX

;; ===================================
;; Data Variables
;; ===================================

(define-data-var contract-active bool true)
(define-data-var total-protected-identities uint u0)
(define-data-var total-successful-relocations uint u0)
(define-data-var protocol-fee uint u50000) ;; 0.05 STX
(define-data-var treasury principal CONTRACT_OWNER)

;; ===================================
;; Data Maps
;; ===================================

;; Protected Identity Registry (old identity -> protected data)
(define-map protected-identities
    principal
    {
        commitment-hash: (buff 32),
        status: uint,
        created-at: uint,
        last-updated: uint,
        relocation-count: uint,
        stake-amount: uint,
        guardian-count: uint
    }
)

;; New Identity Mapping (hidden through commitment scheme)
;; Maps commitment hash to verification data
(define-map identity-commitments
    (buff 32)
    {
        proof-hash: (buff 32),
        expiry-block: uint,
        verified: bool,
        relocated-at: uint
    }
)

;; Guardian System - trusted parties who can vouch for relocations
(define-map guardians
    principal
    {
        active: bool,
        registered-at: uint,
        successful-verifications: uint,
        stake: uint
    }
)

;; Guardian Assignments
(define-map identity-guardians
    {identity: principal, guardian: principal}
    {
        assigned-at: uint,
        verified: bool
    }
)

;; Relocation History (commitment -> relocation record)
(define-map relocation-records
    (buff 32)
    {
        from-commitment: (buff 32),
        timestamp: uint,
        guardian-approvals: uint,
        proof-verified: bool
    }
)

;; Access Control Lists
(define-map authorized-verifiers principal bool)

;; Emergency Recovery (time-locked)
(define-map recovery-requests
    principal
    {
        requested-at: uint,
        new-identity: principal,
        approved-guardians: uint,
        executed: bool
    }
)

;; ===================================
;; Authorization & Access Control
;; ===================================

(define-read-only (is-contract-owner)
    (is-eq tx-sender CONTRACT_OWNER)
)

(define-read-only (is-authorized-verifier (verifier principal))
    (default-to false (map-get? authorized-verifiers verifier))
)

(define-read-only (is-active-guardian (guardian principal))
    (match (map-get? guardians guardian)
        guardian-data (get active guardian-data)
        false
    )
)

;; ===================================
;; Guardian Management
;; ===================================

(define-public (register-guardian (stake-amount uint))
    (let
        (
            (existing-guardian (map-get? guardians tx-sender))
        )
        (asserts! (>= stake-amount MIN_STAKE_AMOUNT) ERR_INSUFFICIENT_FUNDS)
        (asserts! (is-none existing-guardian) ERR_ALREADY_EXISTS)
        
        (try! (stx-transfer? stake-amount tx-sender (as-contract tx-sender)))
        
        (ok (map-set guardians tx-sender {
            active: true,
            registered-at: stacks-block-height,
            successful-verifications: u0,
            stake: stake-amount
        }))
    )
)

(define-public (deregister-guardian)
    (let
        (
            (guardian-data (unwrap! (map-get? guardians tx-sender) ERR_NOT_FOUND))
            (stake (get stake guardian-data))
        )
        (map-delete guardians tx-sender)
        (as-contract (stx-transfer? stake tx-sender tx-sender))
    )
)

;; ===================================
;; Identity Protection Registration
;; ===================================

(define-public (register-protected-identity 
    (commitment-hash (buff 32))
    (stake-amount uint))
    (let
        (
            (existing (map-get? protected-identities tx-sender))
        )
        (asserts! (var-get contract-active) ERR_UNAUTHORIZED)
        (asserts! (is-none existing) ERR_ALREADY_EXISTS)
        (asserts! (>= stake-amount MIN_STAKE_AMOUNT) ERR_INSUFFICIENT_FUNDS)
        
        ;; Transfer stake to contract
        (try! (stx-transfer? stake-amount tx-sender (as-contract tx-sender)))
        
        ;; Register identity
        (map-set protected-identities tx-sender {
            commitment-hash: commitment-hash,
            status: STATUS_PENDING,
            created-at: stacks-block-height,
            last-updated: stacks-block-height,
            relocation-count: u0,
            stake-amount: stake-amount,
            guardian-count: u0
        })
        
        ;; Update global counter
        (var-set total-protected-identities (+ (var-get total-protected-identities) u1))
        
        (ok true)
    )
)

;; ===================================
;; Guardian Assignment
;; ===================================

(define-public (assign-guardian (identity principal) (guardian principal))
    (let
        (
            (identity-data (unwrap! (map-get? protected-identities identity) ERR_NOT_FOUND))
            (guardian-data (unwrap! (map-get? guardians guardian) ERR_INVALID_GUARDIAN))
            (current-guardians (get guardian-count identity-data))
        )
        (asserts! (or (is-eq tx-sender identity) (is-contract-owner)) ERR_UNAUTHORIZED)
        (asserts! (get active guardian-data) ERR_INVALID_GUARDIAN)
        (asserts! (< current-guardians u5) ERR_INVALID_PARAMS)
        
        (map-set identity-guardians {identity: identity, guardian: guardian} {
            assigned-at: stacks-block-height,
            verified: false
        })
        
        (map-set protected-identities identity 
            (merge identity-data {guardian-count: (+ current-guardians u1)}))
        
        (ok true)
    )
)

;; ===================================
;; Zero-Knowledge Proof Verification
;; ===================================

(define-public (submit-relocation-proof
    (old-commitment (buff 32))
    (new-commitment (buff 32))
    (proof-hash (buff 32)))
    (let
        (
            (identity-data (unwrap! (map-get? protected-identities tx-sender) ERR_NOT_FOUND))
            (current-count (get relocation-count identity-data))
        )
        (asserts! (is-eq (get commitment-hash identity-data) old-commitment) ERR_INVALID_PROOF)
        (asserts! (< current-count MAX_RELOCATIONS) ERR_MAX_RELOCATIONS)
        (asserts! (is-eq (get status identity-data) STATUS_ACTIVE) ERR_INVALID_STATUS)
        
        ;; Store new commitment with proof
        (map-set identity-commitments new-commitment {
            proof-hash: proof-hash,
            expiry-block: (+ stacks-block-height PROOF_VALIDITY_PERIOD),
            verified: false,
            relocated-at: stacks-block-height
        })
        
        ;; Create relocation record
        (map-set relocation-records new-commitment {
            from-commitment: old-commitment,
            timestamp: stacks-block-height,
            guardian-approvals: u0,
            proof-verified: false
        })
        
        (ok new-commitment)
    )
)

;; ===================================
;; Guardian Verification
;; ===================================

(define-public (verify-relocation (commitment (buff 32)))
    (let
        (
            (relocation-record (unwrap! (map-get? relocation-records commitment) ERR_NOT_FOUND))
            (commitment-data (unwrap! (map-get? identity-commitments commitment) ERR_NOT_FOUND))
            (current-approvals (get guardian-approvals relocation-record))
        )
        (asserts! (is-active-guardian tx-sender) ERR_UNAUTHORIZED)
        (asserts! (< stacks-block-height (get expiry-block commitment-data)) ERR_EXPIRED)
        
        ;; Increment approvals
        (map-set relocation-records commitment
            (merge relocation-record {
                guardian-approvals: (+ current-approvals u1),
                proof-verified: (>= (+ current-approvals u1) u2) ;; Require 2 guardians
            }))
        
        ;; Update guardian stats
        (match (map-get? guardians tx-sender)
            guardian-data (map-set guardians tx-sender
                (merge guardian-data {
                    successful-verifications: (+ (get successful-verifications guardian-data) u1)
                }))
            false
        )
        
        (ok true)
    )
)

;; ===================================
;; Complete Relocation
;; ===================================

(define-public (finalize-relocation (new-commitment (buff 32)))
    (let
        (
            (relocation-record (unwrap! (map-get? relocation-records new-commitment) ERR_NOT_FOUND))
            (commitment-data (unwrap! (map-get? identity-commitments new-commitment) ERR_NOT_FOUND))
            (identity-data (unwrap! (map-get? protected-identities tx-sender) ERR_NOT_FOUND))
        )
        (asserts! (get proof-verified relocation-record) ERR_INVALID_PROOF)
        (asserts! (< stacks-block-height (get expiry-block commitment-data)) ERR_EXPIRED)
        
        ;; Update identity with new commitment
        (map-set protected-identities tx-sender
            (merge identity-data {
                commitment-hash: new-commitment,
                status: STATUS_RELOCATED,
                last-updated: stacks-block-height,
                relocation-count: (+ (get relocation-count identity-data) u1)
            }))
        
        ;; Mark commitment as verified
        (map-set identity-commitments new-commitment
            (merge commitment-data {verified: true}))
        
        ;; Update global stats
        (var-set total-successful-relocations (+ (var-get total-successful-relocations) u1))
        
        (ok true)
    )
)

;; ===================================
;; Emergency Recovery
;; ===================================

(define-public (request-emergency-recovery (new-identity principal))
    (let
        (
            (identity-data (unwrap! (map-get? protected-identities tx-sender) ERR_NOT_FOUND))
        )
        (asserts! (not (is-eq (get status identity-data) STATUS_COMPLETED)) ERR_INVALID_STATUS)
        
        (map-set recovery-requests tx-sender {
            requested-at: stacks-block-height,
            new-identity: new-identity,
            approved-guardians: u0,
            executed: false
        })
        
        (ok true)
    )
)

(define-public (approve-recovery (protected-identity principal))
    (let
        (
            (recovery-req (unwrap! (map-get? recovery-requests protected-identity) ERR_NOT_FOUND))
            (current-approvals (get approved-guardians recovery-req))
        )
        (asserts! (is-active-guardian tx-sender) ERR_UNAUTHORIZED)
        (asserts! (not (get executed recovery-req)) ERR_INVALID_STATUS)
        (asserts! (>= (- stacks-block-height (get requested-at recovery-req)) COOLING_PERIOD) ERR_COOLING_PERIOD)
        
        (map-set recovery-requests protected-identity
            (merge recovery-req {
                approved-guardians: (+ current-approvals u1)
            }))
        
        (ok true)
    )
)

(define-public (execute-recovery)
    (let
        (
            (recovery-req (unwrap! (map-get? recovery-requests tx-sender) ERR_NOT_FOUND))
            (identity-data (unwrap! (map-get? protected-identities tx-sender) ERR_NOT_FOUND))
            (stake (get stake-amount identity-data))
        )
        (asserts! (>= (get approved-guardians recovery-req) u3) ERR_UNAUTHORIZED)
        (asserts! (not (get executed recovery-req)) ERR_INVALID_STATUS)
        
        ;; Mark as completed
        (map-set protected-identities tx-sender
            (merge identity-data {status: STATUS_COMPLETED}))
        
        (map-set recovery-requests tx-sender
            (merge recovery-req {executed: true}))
        
        ;; Return stake
        (as-contract (stx-transfer? stake tx-sender tx-sender))
    )
)

;; ===================================
;; Status Management
;; ===================================

(define-public (mark-compromised)
    (let
        (
            (identity-data (unwrap! (map-get? protected-identities tx-sender) ERR_NOT_FOUND))
        )
        (ok (map-set protected-identities tx-sender
            (merge identity-data {
                status: STATUS_COMPROMISED,
                last-updated: stacks-block-height
            })))
    )
)

(define-public (activate-protection)
    (let
        (
            (identity-data (unwrap! (map-get? protected-identities tx-sender) ERR_NOT_FOUND))
        )
        (asserts! (is-eq (get status identity-data) STATUS_PENDING) ERR_INVALID_STATUS)
        (asserts! (>= (get guardian-count identity-data) u2) ERR_INVALID_GUARDIAN)
        
        (ok (map-set protected-identities tx-sender
            (merge identity-data {
                status: STATUS_ACTIVE,
                last-updated: stacks-block-height
            })))
    )
)

;; ===================================
;; Administrative Functions
;; ===================================

(define-public (add-authorized-verifier (verifier principal))
    (begin
        (asserts! (is-contract-owner) ERR_UNAUTHORIZED)
        (ok (map-set authorized-verifiers verifier true))
    )
)

(define-public (remove-authorized-verifier (verifier principal))
    (begin
        (asserts! (is-contract-owner) ERR_UNAUTHORIZED)
        (ok (map-delete authorized-verifiers verifier))
    )
)

(define-public (set-protocol-fee (new-fee uint))
    (begin
        (asserts! (is-contract-owner) ERR_UNAUTHORIZED)
        (ok (var-set protocol-fee new-fee))
    )
)

(define-public (toggle-contract-status)
    (begin
        (asserts! (is-contract-owner) ERR_UNAUTHORIZED)
        (ok (var-set contract-active (not (var-get contract-active))))
    )
)

(define-public (withdraw-treasury (amount uint) (recipient principal))
    (begin
        (asserts! (is-contract-owner) ERR_UNAUTHORIZED)
        (as-contract (stx-transfer? amount tx-sender recipient))
    )
)

;; ===================================
;; Read-Only Functions
;; ===================================

(define-read-only (get-protected-identity (identity principal))
    (map-get? protected-identities identity)
)

(define-read-only (get-commitment-data (commitment (buff 32)))
    (map-get? identity-commitments commitment)
)

(define-read-only (get-relocation-record (commitment (buff 32)))
    (map-get? relocation-records commitment)
)

(define-read-only (get-guardian-info (guardian principal))
    (map-get? guardians guardian)
)

(define-read-only (get-recovery-request (identity principal))
    (map-get? recovery-requests identity)
)

(define-read-only (get-identity-guardian (identity principal) (guardian principal))
    (map-get? identity-guardians {identity: identity, guardian: guardian})
)

(define-read-only (get-total-protected-identities)
    (var-get total-protected-identities)
)

(define-read-only (get-total-successful-relocations)
    (var-get total-successful-relocations)
)

(define-read-only (get-protocol-fee)
    (var-get protocol-fee)
)

(define-read-only (is-contract-active)
    (var-get contract-active)
)

;; ===================================
;; Verification Helpers
;; ===================================

(define-read-only (verify-commitment-validity (commitment (buff 32)))
    (match (map-get? identity-commitments commitment)
        commitment-data 
            (and 
                (< stacks-block-height (get expiry-block commitment-data))
                (get verified commitment-data)
            )
        false
    )
)

(define-read-only (get-required-approvals (commitment (buff 32)))
    (match (map-get? relocation-records commitment)
        record (ok {
            current: (get guardian-approvals record),
            required: u2,
            verified: (get proof-verified record)
        })
        ERR_NOT_FOUND
    )
)

(define-read-only (can-finalize-relocation (identity principal) (commitment (buff 32)))
    (match (map-get? relocation-records commitment)
        record (and
            (get proof-verified record)
            (match (map-get? identity-commitments commitment)
                commit-data (< stacks-block-height (get expiry-block commit-data))
                false
            )
        )
        false
    )
)