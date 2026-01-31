use anchor_lang::prelude::*;

declare_id!("FKAFYKd17qkSNgHzpmhTCBBkx2CLnCFLKCns2yfNNf8n");

#[program]
pub mod security_02_owner {
    use super::*;

    pub fn initialize(ctx: Context<Initialize>) -> Result<()> {
        let user_account = &mut ctx.accounts.user_account;
        user_account.points = 100;
        Ok(())
    }

    /// VULNERABLE INSTRUCTION
    /// This instruction expects a `UserAccount` and logs its points.
    /// 
    /// The vulnerability is that `user_account` is passed as `AccountInfo` (UncheckedAccount).
    /// The program attempts to deserialize it manually but FAILS to check if the owner of the account
    /// is the program itself.
    /// 
    /// An attacker can create a fake account with the same data structure, owned by the attacker's program
    /// (or just a system account with data), and pass it here. The program will read the fake data
    /// and act on it (e.g., logging false points, or in a real scenario, allowing withdrawal based on fake balance).
    pub fn vulnerable_read_points(ctx: Context<VulnerableReadPoints>) -> Result<()> {
        let user_account_info = &ctx.accounts.user_account;
        
        // BUG: We manually access data without checking who owns this account.
        // Even if we deserialize correctly, if the owner isn't us, it's a fake account!
        let mut data: &[u8] = &user_account_info.try_borrow_data()?;
        let user_account: UserAccount = AccountDeserialize::try_deserialize(&mut data)?;

        msg!("User points: {}", user_account.points);
        Ok(())
    }

    /// SECURE INSTRUCTION
    /// This instruction uses Anchor's `Account<'info, T>` wrapper.
    /// 
    /// Anchor automatically performs the following checks:
    /// 1. The account is owned by the executing program.
    /// 2. The account is initialized.
    /// 3. The account data matches the `UserAccount` discriminator.
    pub fn secure_read_points(ctx: Context<SecureReadPoints>) -> Result<()> {
        let user_account = &ctx.accounts.user_account;
        msg!("User points: {}", user_account.points);
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Initialize<'info> {
    #[account(
        init,
        payer = user,
        space = 8 + 8
    )]
    pub user_account: Account<'info, UserAccount>,
    #[account(mut)]
    pub user: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct VulnerableReadPoints<'info> {
    /// CHECK: This is unsafe because we don't verify the owner!
    pub user_account: AccountInfo<'info>, 
}

#[derive(Accounts)]
pub struct SecureReadPoints<'info> {
    // SECURE: Anchor checks owner == program_id
    pub user_account: Account<'info, UserAccount>,
}

#[account]
pub struct UserAccount {
    pub points: u64,
}
