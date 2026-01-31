use anchor_lang::prelude::*;
use anchor_lang::solana_program::{system_instruction, program::invoke};

declare_id!("Ek8zHhwc1XpG7ghNisPHj4mDvw24sXj4d2YYFT3fTwT4");

#[program]
pub mod security_04_cpi {
    use super::*;

    /// VULNERABLE INSTRUCTION
    /// This instruction transfers 100 lamports from the user to the destination.
    /// 
    /// The vulnerability is that `sol_transfer_program` is passed as `AccountInfo` (UncheckedAccount).
    /// The instruction invokes this program to perform the transfer.
    /// 
    /// An attacker can pass a malicious program ID as `sol_transfer_program`.
    /// When `invoke` is called, the malicious program executes with the user's signature (CPI authorization).
    /// The malicious program can then issue a NEW instruction to the REAL system program to drain
    /// the user's entire wallet, not just the 100 lamports intended.
    pub fn vulnerable_transfer(ctx: Context<VulnerableTransfer>, amount: u64) -> Result<()> {
        let from = &ctx.accounts.from;
        let to = &ctx.accounts.to;
        let sol_transfer_program = &ctx.accounts.sol_transfer_program;

        // BUG: We blindly invoke whatever program is passed in.
        // If sol_transfer_program is malicious, it takes control here!
        let ix = system_instruction::transfer(
            from.key,
            to.key,
            amount,
        );
        
        invoke(
            &ix,
            &[from.to_account_info(), to.to_account_info(), sol_transfer_program.to_account_info()],
        )?;
        
        Ok(())
    }

    /// SECURE INSTRUCTION
    /// This instruction uses `Program<'info, System>` to validate the program ID.
    /// 
    /// Anchor checks that the account passed matches the System Program ID.
    /// Even if an attacker tries to pass a malicious program, Anchor will reject it
    /// before the instruction logic executes.
    pub fn secure_transfer(ctx: Context<SecureTransfer>, amount: u64) -> Result<()> {
        let from = &ctx.accounts.from;
        let to = &ctx.accounts.to;
        let system_program = &ctx.accounts.system_program;

        let ix = system_instruction::transfer(
            from.key,
            to.key,
            amount,
        );
        
        // SAFE: We know system_program is the real System Program
        invoke(
            &ix,
            &[from.to_account_info(), to.to_account_info(), system_program.to_account_info()],
        )?;
        
        Ok(())
    }
}

#[derive(Accounts)]
pub struct VulnerableTransfer<'info> {
    #[account(mut)]
    pub from: Signer<'info>,
    #[account(mut)] 
    pub to: SystemAccount<'info>,
    /// CHECK: This is unsafe! We don't check if this is the System Program.
    pub sol_transfer_program: AccountInfo<'info>,
}

#[derive(Accounts)]
pub struct SecureTransfer<'info> {
    #[account(mut)]
    pub from: Signer<'info>,
    #[account(mut)]
    pub to: SystemAccount<'info>,
    // SECURE: Anchor verifies this is the System Program
    pub system_program: Program<'info, System>,
}
