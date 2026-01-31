use anchor_lang::prelude::*;

declare_id!("GjFff6GgvsbHjzYV3KTDb5iskdCjCJYD6ezuZcsWxDDw");

#[program]
pub mod security_03_pda {
    use super::*;

    pub fn initialize(ctx: Context<Initialize>) -> Result<()> {
        let vault = &mut ctx.accounts.vault;
        vault.amount = 1000;
        vault.bump = ctx.bumps.vault;
        Ok(())
    }

    /// VULNERABLE INSTRUCTION
    /// This instruction withdraws tokens (conceptually) from a vault.
    /// 
    /// The vulnerability is that the `vault` account is verified to cover the `Vault` struct (discriminator check),
    /// BUT it is NOT verified to belong to the signer.
    /// 
    /// Since the `Vault` struct doesn't store the owner's public key, the "ownership" is determined
    /// solely by the PDA seeds (`[b"vault", user.key]`).
    /// 
    /// Without the `seeds` constraint, Anchor uses the default check which only verifies:
    /// - Account is owned by this program
    /// - Account data matches `Vault` discriminator
    /// 
    /// An attacker (Alice) can pass Bob's vault address as the `vault` account.
    /// The program sees a valid `Vault` account and processes the withdrawal, stealing Bob's funds.
    pub fn vulnerable_withdraw(ctx: Context<VulnerableWithdraw>) -> Result<()> {
        let vault = &mut ctx.accounts.vault;
        vault.amount -= 100;
        msg!("Withdrew 100. remaining: {}", vault.amount);
        Ok(())
    }

    /// SECURE INSTRUCTION
    /// This instruction uses the `seeds` constraint to verify the PDA.
    /// 
    /// `seeds = [b"vault", user.key().as_ref()]` tells Anchor to derive the expected address
    /// using the current signer's key. It then compares this expected address to the actual validation address.
    /// 
    /// If Alice tries to pass Bob's vault, the derived address (using Alice's key) will NOT match
    /// Bob's vault address, and the transaction will fail with a constraint error.
    pub fn secure_withdraw(ctx: Context<SecureWithdraw>) -> Result<()> {
        let vault = &mut ctx.accounts.vault;
        vault.amount -= 100;
        msg!("Withdrew 100. remaining: {}", vault.amount);
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Initialize<'info> {
    #[account(
        init,
        payer = user,
        space = 8 + 8 + 1,
        seeds = [b"vault", user.key().as_ref()],
        bump
    )]
    pub vault: Account<'info, Vault>,
    #[account(mut)]
    pub user: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct VulnerableWithdraw<'info> {
    // VULNERABLE: Missing seeds constraint! 
    // This allows ANY valid Vault account to be passed, regardless of who the signer is.
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    
    pub user: Signer<'info>,
}

#[derive(Accounts)]
pub struct SecureWithdraw<'info> {
    // SECURE: Validates that the vault belongs to the signer.
    #[account(
        mut,
        seeds = [b"vault", user.key().as_ref()],
        bump = vault.bump
    )]
    pub vault: Account<'info, Vault>,
    
    pub user: Signer<'info>,
}

#[account]
pub struct Vault {
    pub amount: u64,
    pub bump: u8,
}
