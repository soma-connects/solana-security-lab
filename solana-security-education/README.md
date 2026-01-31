# 🛡️ Solana Security Educational Repository

> **A comprehensive guide to identifying and fixing common Solana smart contract vulnerabilities using Anchor.**

This repository serves as a practical lab for developers to learn Solana security. It provides 5 core modules, each containing a **vulnerable** implementation and a **secure** fixed version, along with a comprehensive test suite to demonstrate the exploits.

## 📂 Project Structure

```bash
solana-security-education/
├── programs/
│   ├── security-01-signer/     # 1️⃣ Missing Signer Check
│   ├── security-02-owner/      # 2️⃣ Missing Owner Check
│   ├── security-03-pda/        # 3️⃣ PDA Account Spoofing
│   ├── security-04-cpi/        # 4️⃣ Unchecked CPI
│   └── security-05-validation/ # 5️⃣ Missing Input Validation
├── tests/
│   └── security-tests.ts       # 🧪 Exploits & Validation Tests
└── Anchor.toml                 # ⚙️ Project Configuration
```

---

## 🚀 Getting Started

### Prerequisites

- [Rust & Cargo](https://doc.rust-lang.org/cargo/getting-started/installation.html)
- [Solana CLI](https://docs.solana.com/cli/install-solana-cli-tools)
- [Anchor CLI](https://www.anchor-lang.com/docs/installation)
- [Node.js & Yarn](https://nodejs.org/)

### Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/your-username/solana-security-education.git
   cd solana-security-education
   ```

2. **Install dependencies:**
   ```bash
   yarn install
   ```

3. **Build the programs:**
   ```bash
   anchor build
   ```

4. **Run the security tests:**
   ```bash
   anchor test
   ```

---

## 🔒 Vulnerability Deep Dive

This section explains the 5 vulnerability modules included in this project.

### 1️⃣ Missing Signer Check
**The Risk:** Accepting an `AccountInfo` for a sensitive role (like Admin) without verifying that the account actually **signed** the transaction. This allows anyone to impersonate the admin by just passing their public key.

| Implementation | Code Snippet |
| :--- | :--- |
| ❌ **Vulnerable** | `pub admin: AccountInfo<'info>` <br> *No signature check performed.* |
| ✅ **Secure** | `pub admin: Signer<'info>` <br> *Anchor enforces `is_signer` check.* |

---

### 2️⃣ Missing Owner Check (Account Spoofing)
**The Risk:** Reading data from an account without verifying its **owner**. An attacker can create a fake account with the same data layout but owned by their own program, allowing them to feed fake data (e.g., "User has 1000 points") to your contract.

| Implementation | Code Snippet |
| :--- | :--- |
| ❌ **Vulnerable** | `AccountInfo<'info>` + Manual Deserialization <br> *Checks data format, but not the source.* |
| ✅ **Secure** | `Account<'info, UserAccount>` <br> *Anchor enforces `owner == program_id`.* |

---

### 3️⃣ PDA Verification (Seeds Check)
**The Risk:** Trusting an account just because it has the correct "type" (Discriminator), without checking its **identity** (Seeds). An attacker can swap their own valid "Vault" account for a victim's "Vault" account to steal funds if the program doesn't check *which* user the vault belongs to.

| Implementation | Code Snippet |
| :--- | :--- |
| ❌ **Vulnerable** | `#[account(mut)] pub vault: Account<'info, Vault>` <br> *Checks struct type only.* |
| ✅ **Secure** | `seeds = [b"vault", user.key().as_ref()]` <br> *Verifies the address matches the expected seeds.* |

---

### 4️⃣ Unchecked CPI (Cross-Program Invocation)
**The Risk:** Passing a target program for CPI as an `AccountInfo` without checking its ID. An attacker can pass a **malicious program** instead of the real System Program or Token Program. The `invoke` call will then pass the user's signing authority to the malicious program.

| Implementation | Code Snippet |
| :--- | :--- |
| ❌ **Vulnerable** | `pub token_program: AccountInfo<'info>` <br> *Blindly invokes whatever program is passed.* |
| ✅ **Secure** | `pub token_program: Program<'info, Token>` <br> *Checks correct Program ID.* |

---

### 5️⃣ Missing Input Validation
**The Risk:** Failing to check if input arguments are within a safe logical range. For example, allowing an admin to set a protocol fee to 50% or 150%, which could break the protocol math or lock user funds.

| Implementation | Code Snippet |
| :--- | :--- |
| ❌ **Vulnerable** | `pub fn set_fee(ctx, fee: u16)` <br> *Sets value directly with no checks.* |
| ✅ **Secure** | `require!(fee <= 1000, MyError::FeeTooHigh)` <br> *Enforces strict bounds (e.g., max 10%).* |

---

## 🧪 Testing Strategy

The test suite in `tests/security-tests.ts` contains two types of tests for every module:

1.  **Exploit Test**: Demonstrates how the vulnerability can be abused (e.g., updating admin without a signature).
2.  **Secure Test**: Confirms that the fixed instruction properly blocks the exploit (e.g., failing with `ConstraintSeeds` or `Signature verification failed`).

Example Output:
```
  solana-security-education
    Security 01: Missing Signer Check
      ✔ Vulnerable: Updates admin WITHOUT signature
      ✔ Secure: Fails to update admin without signature
    Security 02: Missing Owner Check
      ✔ Vulnerable: Reads data from unowned/fake account
      ✔ Secure: Fails when account owner is wrong
    ...
```

---

## 🤝 Contributing

This project was built for the **SuperteamNG** generic bounty. Contributions to add more vulnerability examples are welcome!

1. Fork the repo
2. Create your feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add some amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

---

**License**: MIT
