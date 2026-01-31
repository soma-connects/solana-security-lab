use anchor_lang::prelude::*;

declare_id!("5r1kMP3oyvQZjUXNjRBJNdw3oU3YMFkqDvgqkigjh87J");

#[program]
pub mod security_01_signer {
    use super::*;

    pub fn initialize(ctx: Context<Initialize>) -> Result<()> {
        let admin_config = &mut ctx.accounts.admin_config;
        admin_config.admin = ctx.accounts.admin.key();
        Ok(())
    }

    /// VULNERABLE INSTRUCTION
    /// This instruction allows anyone to update the admin address, provided they pass
    /// the current admin's public key as `admin`.
    /// 
    /// The vulnerability is that `admin` is passed as `AccountInfo` (or `UncheckedAccount`),
    /// and there is no check to verify that `admin.is_signer` is true.
    /// 
    /// An attacker can simply pass the admin's public key into this account slot
    /// without possessing the private key, and the program will execute successfully.
    pub fn vulnerable_update_admin(ctx: Context<VulnerableUpdateAdmin>) -> Result<()> {
        let admin_config = &mut ctx.accounts.admin_config;
        // BUG: We accept the new admin without the current admin signing!
        admin_config.admin = ctx.accounts.new_admin.key();
        Ok(())
    }

    /// SECURE INSTRUCTION
    /// This instruction requires the current admin to sign the transaction.
    /// 
    /// By using the `Signer<'info>` type for the `admin` account, Anchor automatically
    /// checks that `admin.is_signer` is true. If not, the transaction fails before
    /// executing the instruction logic.
    pub fn secure_update_admin(ctx: Context<SecureUpdateAdmin>) -> Result<()> {
        let admin_config = &mut ctx.accounts.admin_config;
        admin_config.admin = ctx.accounts.new_admin.key();
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Initialize<'info> {
    #[account(
        init,
        payer = admin,
        space = 8 + 32
    )]
    pub admin_config: Account<'info, AdminConfig>,
    #[account(mut)]
    pub admin: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct VulnerableUpdateAdmin<'info> {
    #[account(
        mut,
        has_one = admin // Verifies admin_config.admin == admin.key()
    )]
    pub admin_config: Account<'info, AdminConfig>,
    
    /// CHECK: This is unsafe because we don't check if this is the signer.
    /// We only check that the key matches the one stored in admin_config.
    pub admin: AccountInfo<'info>, 
    
    pub new_admin: SystemAccount<'info>,
}

#[derive(Accounts)]
pub struct SecureUpdateAdmin<'info> {
    #[account(
        mut,
        has_one = admin
    )]
    pub admin_config: Account<'info, AdminConfig>,
    
    // SECURE: Enforces that the account signed the transaction
    pub admin: Signer<'info>,
    
    pub new_admin: SystemAccount<'info>,
}

#[account]
pub struct AdminConfig {
    pub admin: Pubkey,
}
