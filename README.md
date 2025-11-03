# 🛂 Blockchain Passport System

A decentralized passport and visa management system built on the Stacks blockchain using Clarity smart contracts. Issue, verify, and manage travel credentials with cryptographic security and transparency.

## ✨ Features

- 📋 **Digital Passport Issuance**: Create tamper-proof digital passports
- 🛂 **Visa Management**: Issue country-specific visas with expiration dates  
- 🔐 **Authorized Issuers**: Only approved entities can issue credentials
- ✅ **Real-time Verification**: Instantly verify passport and visa validity
- 🚫 **Revocation System**: Revoke compromised or invalid documents
- 📊 **Analytics Dashboard**: Track issuance statistics and system metrics

## 🚀 Quick Start

### Prerequisites

```bash
npm install -g @hirosystems/clarinet-cli
```

### Installation

```bash
git clone <repository-url>
cd blockchain-passport
clarinet console
```

## 📖 Usage Guide

### 🏛️ For Government Authorities

#### Authorize New Issuer
```clarity
(contract-call? .blockchain-passport authorize-issuer 'SP2J6ZY48GV1EZ5V2V5RB9MP66SW86PYKKNRV9EJ7)
```

#### Issue Passport
```clarity
(contract-call? .blockchain-passport issue-passport 
  'SP2J6ZY48GV1EZ5V2V5RB9MP66SW86PYKKNRV9EJ7
  "PP123456789"
  "John Doe"
  "United States"
  "1990-01-01"
  u10)
```

#### Issue Visa
```clarity
(contract-call? .blockchain-passport issue-visa
  'SP2J6ZY48GV1EZ5V2V5RB9MP66SW86PYKKNRV9EJ7
  "Canada"
  "V987654321"
  "Tourist"
  u90)
```

### 🔍 For Verification Services

#### Verify Passport
```clarity
(contract-call? .blockchain-passport verify-passport 'SP2J6ZY48GV1EZ5V2V5RB9MP66SW86PYKKNRV9EJ7)
```

#### Verify Visa
```clarity
(contract-call? .blockchain-passport verify-visa 'SP2J6ZY48GV1EZ5V2V5RB9MP66SW86PYKKNRV9EJ7 "Canada")
```

### 🚫 Revocation Management

#### Revoke Passport
```clarity
(contract-call? .blockchain-passport revoke-passport 'SP2J6ZY48GV1EZ5V2V5RB9MP66SW86PYKKNRV9EJ7)
```

#### Revoke Visa
```clarity
(contract-call? .blockchain-passport revoke-visa 'SP2J6ZY48GV1EZ5V2V5RB9MP66SW86PYKKNRV9EJ7 "Canada")
```

## 📊 Analytics & Monitoring

### Check System Statistics
```clarity
(contract-call? .blockchain-passport get-system-stats)
```

### View Issuer Performance
```clarity
(contract-call? .blockchain-passport get-issuer-stats 'SP2J6ZY48GV1EZ5V2V5RB9MP66SW86PYKKNRV9EJ7)
```

## 🔒 Security Features

- **Multi-signature Authorization**: Only pre-approved issuers can create credentials
- **Time-based Validation**: Automatic expiration checking
- **Immutable Records**: Blockchain-based tamper resistance  
- **Revocation Tracking**: Real-time status updates
- **Access Control**: Role-based permission system

## 🧪 Testing

```bash
clarinet test
```

## 🛠️ Development

### Project Structure
```
├── contracts/
│   └── blockchain-passport.clar
├── tests/
├── settings/
└── Clarinet.toml
```

### Error Codes
- `u100`: Unauthorized access
- `u101`: Passport not found
- `u102`: Passport expired
- `u103`: Passport revoked
- `u104`: Invalid issuer
- `u105`: Passport already exists
- `u106`: Invalid expiry date

## 🤝 Contributing

1. Fork the repository
2. Create feature branch (`git checkout -b feature/amazing-feature`)
3. Commit changes (`git commit -m 'Add amazing feature'`)
4. Push to branch (`git push origin feature/amazing-feature`)
5. Open Pull Request

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

## 🌟 Roadmap

- [ ] Multi-country visa support
- [ ] Biometric data integration
- [ ] Mobile app interface
- [ ] API gateway development
- [ ] Cross-chain compatibility

---

Built with ❤️ using Clarity and Stacks blockchain
```

**Git Commit Message:**
```
feat: implement blockchain passport system with digital credential issuance and verification
```

**GitHub Pull Request Title:**
```
🛂 Add Blockchain Passport System - Digital Travel Credential Management
```

**GitHub Pull Request Description:**
```
## 🚀 New Feature: Blockchain Passport System

This PR introduces a comprehensive digital passport and visa management system built on Clarity smart contracts.

### ✨ What's Added

- **Digital Passport Issuance**: Secure, tamper-proof passport creation with expiration management
- **Visa Management System**: Country-specific visa issuance with validity tracking  
- **Authorization Framework**: Role-based access control for credential issuers
- **Real-time Verification**: Instant validation of passport and visa authenticity
- **Revocation Capabilities**: Emergency revocation system for compromised documents
- **Analytics Dashboard**: Comprehensive statistics and monitoring tools

### 🔧 Technical Implementation

- Complete Clarity smart contract (150+ lines)
