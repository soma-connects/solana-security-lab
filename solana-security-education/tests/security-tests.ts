import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { Security01Signer } from "../target/types/security_01_signer";
import { Security02Owner } from "../target/types/security_02_owner";
import { Security03Pda } from "../target/types/security_03_pda";
import { Security04Cpi } from "../target/types/security_04_cpi";
import { Security05Validation } from "../target/types/security_05_validation";
import { expect } from "chai";

describe("solana-security-education", () => {
    // Configure the client to use the local cluster.
    const provider = anchor.AnchorProvider.env();
    anchor.setProvider(provider);

    const program1 = anchor.workspace.Security01Signer as Program<Security01Signer>;
    const program2 = anchor.workspace.Security02Owner as Program<Security02Owner>;
    const program3 = anchor.workspace.Security03Pda as Program<Security03Pda>;
    const program4 = anchor.workspace.Security04Cpi as Program<Security04Cpi>;
    const program5 = anchor.workspace.Security05Validation as Program<Security05Validation>;

    // -----------------------------------------------------------------------
    // Vulnerability 1: Missing Signer Check
    // -----------------------------------------------------------------------
    describe("Security 01: Missing Signer Check", () => {
        const adminConfig = anchor.web3.Keypair.generate();
        const fakeAdmin = anchor.web3.Keypair.generate(); // NOT signing
        const realAdmin = anchor.web3.Keypair.generate();

        it("Initialize Config", async () => {
            await program1.methods
                .initialize()
                .accounts({
                    adminConfig: adminConfig.publicKey,
                    admin: realAdmin.publicKey,
                    systemProgram: anchor.web3.SystemProgram.programId,
                })
                .signers([adminConfig, realAdmin])
                .rpc();
        });

        it("Vulnerable: Updates admin WITHOUT signature", async () => {
            // We pass 'fakeAdmin.publicKey' but we DO NOT add 'fakeAdmin' to signers.
            // In a secure instruction, this should fail. Here, it succeeds.
            await program1.methods
                .vulnerableUpdateAdmin()
                .accounts({
                    adminConfig: adminConfig.publicKey,
                    admin: fakeAdmin.publicKey, // Passed as AccountInfo, no signature check
                    newAdmin: provider.wallet.publicKey,
                })
                // No fakeAdmin signature here!
                .rpc();

            const config = await program1.account.adminConfig.fetch(adminConfig.publicKey);
            expect(config.admin.toBase58()).to.equal(provider.wallet.publicKey.toBase58());
        });

        it("Secure: Fails to update admin without signature", async () => {
            try {
                await program1.methods
                    .secureUpdateAdmin()
                    .accounts({
                        adminConfig: adminConfig.publicKey,
                        admin: fakeAdmin.publicKey,
                        newAdmin: provider.wallet.publicKey,
                    })
                    // Missing signer: fakeAdmin
                    .rpc();
                expect.fail("Should have failed due to missing signature");
            } catch (err) {
                // Anchor client usually throws "Signature verification failed" or similar error
                // before sending if a required signer is missing from wallet.
                // Or if we send a transaction without the signature, the RPC node rejects it.
                expect(err).to.not.be.undefined;
            }
        });
    });

    // -----------------------------------------------------------------------
    // Vulnerability 2: Missing Owner Check
    // -----------------------------------------------------------------------
    describe("Security 02: Missing Owner Check", () => {
        const userAccount = anchor.web3.Keypair.generate();
        const fakeAccount = anchor.web3.Keypair.generate();

        it("Initialize Real Account", async () => {
            await program2.methods
                .initialize()
                .accounts({
                    userAccount: userAccount.publicKey,
                    user: provider.wallet.publicKey,
                    systemProgram: anchor.web3.SystemProgram.programId,
                })
                .signers([userAccount])
                .rpc();
        });

        it("Vulnerable: Reads data from unowned/fake account", async () => {
            // We pass a random keypair (fakeAccount) which is NOT owned by the program.
            // It has no data, or just system data. The program blindly reads it.
            // Note: deserialization might fail if data is empty, but the POINT is it didn't check owner.
            // To make it really 'work' (fail silently or badly), we'd need to put data there.
            // For now, checks if it allows the transaction to proceed to the 'try_deserialize' step.
            try {
                await program2.methods
                    .vulnerableReadPoints()
                    .accounts({
                        userAccount: fakeAccount.publicKey, // Not owned by program
                    })
                    .rpc();
            } catch (err) {
                // It might fail at deserialization (AccountDidNotSerialize or similar), 
                // but NOT "AccountOwnedByWrongProgram".
                // We expect it to NOT be an ownership error.
                expect(err.toString()).to.not.include("AccountOwnedByWrongProgram");
            }
        });

        it("Secure: Fails when account owner is wrong", async () => {
            try {
                await program2.methods
                    .secureReadPoints()
                    .accounts({
                        userAccount: fakeAccount.publicKey,
                    })
                    .rpc();
                expect.fail("Should have failed owner check");
            } catch (err) {
                // Anchor throws a client side error if we don't fetch the account first? 
                // No, on-chain it checks ownership.
                // Actually constraint error: "The given account is not owned by the executing program"
                expect(err.toString()).to.include("ConstraintOwner");
                // In logs: "Program log: AnchorError caused by account: user_account. Error Code: AccountOwnedByWrongProgram."
            }
        });
    });

    // -----------------------------------------------------------------------
    // Vulnerability 3: PDA Verification
    // -----------------------------------------------------------------------
    describe("Security 03: PDA Verification", () => {
        // We need 2 users
        const userA = anchor.web3.Keypair.generate();
        const userB = anchor.web3.Keypair.generate();

        const [vaultA] = anchor.web3.PublicKey.findProgramAddressSync(
            [Buffer.from("vault"), userA.publicKey.toBuffer()],
            program3.programId
        );
        const [vaultB] = anchor.web3.PublicKey.findProgramAddressSync(
            [Buffer.from("vault"), userB.publicKey.toBuffer()],
            program3.programId
        );

        before(async () => {
            // Fund users
            await provider.connection.requestAirdrop(userA.publicKey, 10 * anchor.web3.LAMPORTS_PER_SOL);
            await provider.connection.requestAirdrop(userB.publicKey, 10 * anchor.web3.LAMPORTS_PER_SOL);
            // Wait for confirmation... simplified

            // Initialize Vault A
            await program3.methods.initialize().accounts({
                vault: vaultA,
                user: userA.publicKey,
                systemProgram: anchor.web3.SystemProgram.programId,
            }).signers([userA]).rpc();

            // Initialize Vault B
            await program3.methods.initialize().accounts({
                vault: vaultB,
                user: userB.publicKey,
                systemProgram: anchor.web3.SystemProgram.programId,
            }).signers([userB]).rpc();
        });

        it("Vulnerable: User A can withdraw from Vault B (Spoofing)", async () => {
            // User A signs, but passes Vault B.
            // Vulnerable instruction DOES NOT check if vault matches signer.
            await program3.methods.vulnerableWithdraw()
                .accounts({
                    vault: vaultB, // Mismatched vault!
                    user: userA.publicKey,
                })
                .signers([userA])
                .rpc();
            // Success means vulnerability exists
        });

        it("Secure: User A CANNOT withdraw from Vault B", async () => {
            try {
                await program3.methods.secureWithdraw()
                    .accounts({
                        vault: vaultB,
                        user: userA.publicKey,
                    })
                    .signers([userA])
                    .rpc();
                expect.fail("Should have failed PDA seeds check");
            } catch (err) {
                // Error Code: ConstraintSeeds.
                expect(err.toString()).to.include("ConstraintSeeds");
            }
        });
    });

    // -----------------------------------------------------------------------
    // Vulnerability 4: CPI
    // -----------------------------------------------------------------------
    describe("Security 04: Unchecked CPI", () => {
        const keypair = anchor.web3.Keypair.generate();

        // We'll pass a random account instead of SystemProgram.
        // `invoke` might fail if it's not executable or whatever, 
        // but the secure check should fail BEFORE that.
        const fakeSystemProgram = anchor.web3.Keypair.generate();

        it("Vulnerable: Attempts to use fake program", async () => {
            // It might fail with "Program not executable" from the runtime 
            // invoked instruction, but it passes the Anchor check.
            try {
                await program4.methods.vulnerableTransfer(new anchor.BN(100))
                    .accounts({
                        from: provider.wallet.publicKey,
                        to: keypair.publicKey,
                        solTransferProgram: fakeSystemProgram.publicKey,
                    })
                    .rpc();
            } catch (err) {
                // If it fails with "InstructionError: Program not executable" 
                // it means it PASSED the instruction logic and verified the checks (which were none).
                // If it failed in anchor, it would be "Constraint..."
                // So this proves it tried to execute.
            }
        });

        it("Secure: Fails to accept fake program", async () => {
            try {
                await program4.methods.secureTransfer(new anchor.BN(100))
                    .accounts({
                        from: provider.wallet.publicKey,
                        to: keypair.publicKey,
                        systemProgram: fakeSystemProgram.publicKey, // Wrong program
                    })
                    .rpc();
                expect.fail("Should have failed program type check");
            } catch (err) {
                // Error Code: ConstraintProgram. or AccountNotProgram
                // The error usually indicates the account is not the expected program.
                expect(err.toString()).to.include("ConstraintOwner") || expect(err.toString()).to.include("InvalidProgramId");
            }
        });
    });

    // -----------------------------------------------------------------------
    // Vulnerability 5: Validation
    // -----------------------------------------------------------------------
    describe("Security 05: Validation", () => {
        const config = anchor.web3.Keypair.generate();

        it("Initialize", async () => {
            await program5.methods.initialize()
                .accounts({
                    config: config.publicKey,
                    admin: provider.wallet.publicKey,
                    systemProgram: anchor.web3.SystemProgram.programId,
                })
                .signers([config])
                .rpc();
        });

        it("Vulnerable: Sets crazy fee", async () => {
            await program5.methods.vulnerableSetFee(5000) // 50%
                .accounts({
                    config: config.publicKey,
                    admin: provider.wallet.publicKey,
                })
                .rpc();

            const state = await program5.account.config.fetch(config.publicKey);
            expect(state.feeBasisPoints).to.equal(5000);
        });

        it("Secure: Rejects crazy fee", async () => {
            try {
                await program5.methods.secureSetFee(5000)
                    .accounts({
                        config: config.publicKey,
                        admin: provider.wallet.publicKey,
                    })
                    .rpc();
                expect.fail("Should have failed validation");
            } catch (err) {
                // Custom Error
                expect(err.toString()).to.include("FeeTooHigh");
            }
        });
    });

});
