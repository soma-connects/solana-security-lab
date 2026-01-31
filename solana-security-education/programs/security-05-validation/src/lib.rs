use anchor_lang::prelude::*;

declare_id!("Bzi8qzLX3CXBLHZDYfbRYjYcytxx5LajcC8xjHvKwGsx");

#[program]
pub mod security_05_validation {
    use super::*;

    pub fn initialize(ctx: Context<Initialize>) -> Result<()> {
        let config = &mut ctx.accounts.config;
        config.admin = ctx.accounts.admin.key();
        config.fee_basis_points = 0;
        Ok(())
    }

    /// VULNERABLE INSTRUCTION
    /// This instruction sets the protocol fee.
    /// 
    /// The vulnerability is a LOGIC error due to missing validation.
    /// We verify the admin signed, but we don't verify the `new_fee` value.
    /// 
    /// An admin (or a compromised admin key) could set the fee to 100% (10000 basis points)
    /// or even greater, breaking the protocol logic or stealing user funds.
    pub fn vulnerable_set_fee(ctx: Context<VulnerableSetFee>, new_fee: u16) -> Result<()> {
        let config = &mut ctx.accounts.config;
        
        // BUG: No check on the size of new_fee!
        // Could be set to > 10000 (100%), breaking math downstream.
        config.fee_basis_points = new_fee;
        
        Ok(())
    }

    /// SECURE INSTRUCTION
    /// This instruction validates the input to ensure it's within safe bounds.
    /// 
    /// We use a manual check (or could use an Anchor constraint) to ensure
    /// the fee does not exceed a reasonable maximum (e.g., 10% or 1000 basis points).
    pub fn secure_set_fee(ctx: Context<SecureSetFee>, new_fee: u16) -> Result<()> {
        let config = &mut ctx.accounts.config;
        
        // SECURE: explicit input validation
        require!(new_fee <= 1000, CustomError::FeeTooHigh); // Max 10%
        
        config.fee_basis_points = new_fee;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Initialize<'info> {
    #[account(
        init,
        payer = admin,
        space = 8 + 32 + 2
    )]
    pub config: Account<'info, Config>,
    #[account(mut)]
    pub admin: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct VulnerableSetFee<'info> {
    #[account(
        mut,
        has_one = admin
    )]
    pub config: Account<'info, Config>,
    pub admin: Signer<'info>,
}

#[derive(Accounts)]
pub struct SecureSetFee<'info> {
    #[account(
        mut,
        has_one = admin
    )]
    pub config: Account<'info, Config>,
    pub admin: Signer<'info>,
}

#[account]
pub struct Config {
    pub admin: Pubkey,
    pub fee_basis_points: u16,
}

#[error_code]
pub enum CustomError {
    #[msg("Fee cannot exceed 1000 basis points (10%)")]
    FeeTooHigh,
}
