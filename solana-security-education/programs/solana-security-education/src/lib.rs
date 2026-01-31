use anchor_lang::prelude::*;

declare_id!("FDDgkG6MuWHgC7WNg6mpdM6jx1z6XvVTgeA8CYfZDRE8");

#[program]
pub mod solana_security_education {
    use super::*;

    pub fn initialize(ctx: Context<Initialize>) -> Result<()> {
        msg!("Greetings from: {:?}", ctx.program_id);
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Initialize {}
