# Apricate - Witness Protection Program on Stacks

A privacy-preserving identity relocation system built on the Stacks blockchain, enabling secure identity migration with zero-knowledge proof verification and decentralized guardian networks.

## Overview

Apricate introduces a novel Web3 use case that combines cryptographic privacy guarantees with verifiable credential portability. The protocol enables individuals to relocate their on-chain identities while maintaining verifiable continuity through commitment schemes and multi-party verification, without revealing the link between old and new identities.

## Key Features

### Zero-Knowledge Proof System
- **Commitment-based privacy**: Identities are protected through cryptographic commitment hashes
- **Proof verification**: Relocations require cryptographic proofs without revealing underlying identity data
- **Time-locked validity**: Proofs expire after 7 days (1,008 blocks) to ensure timely processing

### Decentralized Guardian Network
- **Staked verifiers**: Guardians must stake minimum 1 STX to participate
- **Multi-signature approval**: Relocations require verification from 2+ guardians
- **Reputation tracking**: System tracks successful verifications for each guardian
- **Economic security**: Stakes ensure honest behavior and prevent Sybil attacks

### Secure Identity Relocation
- **Limited relocations**: Maximum of 5 relocations per identity to prevent abuse
- **Guardian approval required**: Each relocation needs multiple guardian signatures
- **Status-based state machine**: Clear lifecycle from pending → active → relocated
- **Cooling periods**: 24-hour (144 blocks) waiting period for sensitive operations

### Emergency Recovery
- **Multi-guardian approval**: Requires 3+ guardian approvals for recovery
- **Time-lock protection**: Cooling period prevents rushed or malicious recovery
- **Stake return**: Protected stakes are returned upon successful recovery

## Architecture

### Core Components

**Protected Identity Registry**
- Stores commitment hashes for protected identities
- Tracks status, relocation count, and guardian assignments
- Maintains stake amounts for economic security

**Identity Commitments**
- Maps commitment hashes to verification data
- Stores proof hashes and expiry blocks
- Tracks verification status and relocation timestamps

**Guardian System**
- Manages registration and deregistration of guardians
- Tracks successful verifications and reputation
- Handles stake management and guardian assignments

**Relocation Records**
- Links old and new commitments
- Counts guardian approvals
- Verifies proof completion

**Recovery Mechanism**
- Time-locked emergency identity recovery
- Multi-guardian approval system
- Protects against lost access while preventing fraud

## Use Cases

### Whistleblower Protection
Corporate or government whistleblowers can create new on-chain identities while maintaining verifiable credentials from their previous identity, without revealing the connection between the two.

### Victim Privacy
Individuals fleeing domestic violence, stalking, or harassment can migrate to new blockchain identities while preserving their legitimate on-chain reputation and assets.

### Privacy Migration
Users concerned about privacy can move between wallets while proving continuity of identity to trusted parties, without publicly linking the addresses.

### Credential Portability
Transfer reputation, qualifications, or credentials between identities with cryptographic proof of ownership, enabling fresh starts without losing verified achievements.

### Legal Identity Changes
Individuals undergoing legal name changes or identity transitions can migrate their on-chain presence while maintaining verifiable history.

## Smart Contract Functions

### Registration & Setup

**`register-protected-identity`**
```clarity
(register-protected-identity (commitment-hash (buff 32)) (stake-amount uint))
```
Registers a new protected identity with initial commitment hash and stake.

**`register-guardian`**
```clarity
(register-guardian (stake-amount uint))
```
Registers caller as a guardian with minimum stake requirement.

**`assign-guardian`**
```clarity
(assign-guardian (identity principal) (guardian principal))
```
Assigns a guardian to protect and verify a specific identity.

### Identity Relocation

**`submit-relocation-proof`**
```clarity
(submit-relocation-proof (old-commitment (buff 32)) (new-commitment (buff 32)) (proof-hash (buff 32)))
```
Submits a cryptographic proof for identity relocation from old to new commitment.

**`verify-relocation`**
```clarity
(verify-relocation (commitment (buff 32)))
```
Guardian function to verify and approve a relocation proof.

**`finalize-relocation`**
```clarity
(finalize-relocation (new-commitment (buff 32)))
```
Completes the relocation process after sufficient guardian approvals.

### Status Management

**`activate-protection`**
```clarity
(activate-protection)
```
Activates protection status after assigning minimum 2 guardians.

**`mark-compromised`**
```clarity
(mark-compromised)
```
Marks identity as compromised if security is breached.

### Emergency Recovery

**`request-emergency-recovery`**
```clarity
(request-emergency-recovery (new-identity principal))
```
Initiates emergency recovery process to a new identity.

**`approve-recovery`**
```clarity
(approve-recovery (protected-identity principal))
```
Guardian approval for emergency recovery requests.

**`execute-recovery`**
```clarity
(execute-recovery)
```
Executes recovery after sufficient guardian approvals and cooling period.

### Guardian Management

**`deregister-guardian`**
```clarity
(deregister-guardian)
```
Removes guardian status and returns stake.

### Read-Only Functions

**`get-protected-identity`**
```clarity
(get-protected-identity (identity principal))
```
Retrieves protected identity information.

**`get-commitment-data`**
```clarity
(get-commitment-data (commitment (buff 32)))
```
Returns commitment verification data.

**`get-relocation-record`**
```clarity
(get-relocation-record (commitment (buff 32)))
```
Gets relocation record for a commitment.

**`get-guardian-info`**
```clarity
(get-guardian-info (guardian principal))
```
Returns guardian registration and reputation data.

**`verify-commitment-validity`**
```clarity
(verify-commitment-validity (commitment (buff 32)))
```
Checks if a commitment is valid and verified.

**`can-finalize-relocation`**
```clarity
(can-finalize-relocation (identity principal) (commitment (buff 32)))
```
Determines if a relocation can be finalized.

**`get-total-protected-identities`**
```clarity
(get-total-protected-identities)
```
Returns total number of protected identities.

**`get-total-successful-relocations`**
```clarity
(get-total-successful-relocations)
```
Returns count of successful relocations.

## Protocol Parameters

- **Minimum Stake**: 1 STX (1,000,000 micro-STX)
- **Maximum Relocations**: 5 per identity
- **Cooling Period**: 144 blocks (~24 hours)
- **Proof Validity**: 1,008 blocks (~7 days)
- **Required Guardian Approvals**: 2 for relocations, 3 for recovery
- **Maximum Guardians per Identity**: 5
- **Protocol Fee**: 0.05 STX (50,000 micro-STX)

## Status Lifecycle

1. **PENDING (1)**: Initial registration, awaiting guardian assignment
2. **ACTIVE (2)**: Fully activated with guardians, can initiate relocations
3. **RELOCATED (3)**: Successfully relocated to new identity
4. **COMPROMISED (4)**: Security breach detected
5. **COMPLETED (5)**: Protection period ended, recovery executed

## Security Model

### Economic Security
- Guardians stake tokens, creating economic incentive for honest behavior
- Protected identities stake funds, demonstrating commitment
- Stakes are slashed or returned based on protocol rules

### Cryptographic Security
- Commitment schemes hide actual identity data
- Zero-knowledge proofs enable verification without revelation
- Multi-party computation through guardian network

### Time-Based Security
- Cooling periods prevent rushed malicious actions
- Proof expiry enforces timely processing
- Recovery delays protect against unauthorized access

### Access Control
- Role-based permissions (contract owner, guardians, protected identities)
- Multi-signature requirements for critical operations
- Status-based state machine prevents invalid transitions

## Administrative Functions

Contract owners can:
- Add/remove authorized verifiers
- Set protocol fees
- Toggle contract active status
- Withdraw treasury funds
- Manage emergency situations

## Integration Guide

### For Protected Identities

1. **Initial Setup**
   - Generate commitment hash for your identity
   - Register with `register-protected-identity`
   - Assign minimum 2 trusted guardians
   - Activate protection

2. **Relocation Process**
   - Generate new commitment hash
   - Create cryptographic proof
   - Submit proof with `submit-relocation-proof`
   - Wait for guardian verifications
   - Finalize relocation

3. **Emergency Recovery**
   - Request recovery with new identity address
   - Contact guardians for approval
   - Wait for cooling period
   - Execute recovery after approvals

### For Guardians

1. **Registration**
   - Stake minimum 1 STX
   - Register as guardian
   - Get assigned to protected identities

2. **Verification Duties**
   - Monitor relocation requests
   - Verify cryptographic proofs
   - Approve legitimate relocations
   - Participate in recovery approvals

3. **Reputation Building**
   - Successful verifications increase reputation
   - Higher reputation attracts more assignments
   - Maintain active status for eligibility

## Gas Optimization

- Efficient map-based storage structures
- Minimal on-chain data storage
- Batch operations where possible
- Optimized read-only functions for queries
- Single-pass verification logic

## Future Enhancements

- Integration with existing identity protocols (DID, SBTs)
- Cross-chain relocation support via bridges
- Advanced ZK-SNARK proof systems
- Automated guardian selection algorithms
- Reputation-weighted voting for guardians
- Insurance pools for compromised identities
- Integration with DeFi protocols for credential-based lending
