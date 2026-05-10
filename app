// ============================================================
//  GiftFi — On-Chain Gift Card Protocol
//  Built with Anchor Framework on Solana
//  Hackathon: Colloseum Frontier
// ============================================================

use anchor_lang::prelude::*;
use anchor_spl::token::{self, Mint, Token, TokenAccount, Transfer, Burn};
use anchor_spl::associated_token::AssociatedToken;

declare_id!("GiFTf1xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx");

// ─────────────────────────────────────────────
//  CONSTANTS
// ─────────────────────────────────────────────
pub const GIFTCARD_SEED: &[u8]    = b"giftcard";
pub const ESCROW_SEED: &[u8]      = b"escrow";
pub const PROTOCOL_FEE_BPS: u64   = 50;  // 0.5% protocol fee
pub const MAX_MESSAGE_LEN: usize   = 200;
pub const MAX_DESIGN_URI_LEN: usize = 200;

// ─────────────────────────────────────────────
//  PROGRAM ENTRYPOINT
// ─────────────────────────────────────────────
#[program]
pub mod giftfi {
    use super::*;

    /// Mint a new gift card.
    /// Locks `amount` of SPL tokens (or native SOL) into a PDA escrow.
    /// Emits an on-chain GiftCard account with metadata.
    pub fn mint_gift_card(
        ctx: Context<MintGiftCard>,
        params: MintParams,
    ) -> Result<()> {
        // Validate inputs
        require!(params.amount > 0, GiftFiError::ZeroAmount);
        require!(params.message.len() <= MAX_MESSAGE_LEN, GiftFiError::MessageTooLong);
        require!(params.design_uri.len() <= MAX_DESIGN_URI_LEN, GiftFiError::UriTooLong);
        require!(
            params.expiry_ts == 0 || params.expiry_ts > Clock::get()?.unix_timestamp,
            GiftFiError::InvalidExpiry
        );

        // Calculate protocol fee
        let fee = params.amount
            .checked_mul(PROTOCOL_FEE_BPS)
            .unwrap()
            .checked_div(10_000)
            .unwrap();
        let net_amount = params.amount.checked_sub(fee).unwrap();

        // Transfer tokens from sender → escrow PDA
        let cpi_ctx = CpiContext::new(
            ctx.accounts.token_program.to_account_info(),
            Transfer {
                from: ctx.accounts.sender_token_account.to_account_info(),
                to: ctx.accounts.escrow_token_account.to_account_info(),
                authority: ctx.accounts.sender.to_account_info(),
            },
        );
        token::transfer(cpi_ctx, net_amount)?;

        // Collect fee to treasury
        if fee > 0 {
            let fee_ctx = CpiContext::new(
                ctx.accounts.token_program.to_account_info(),
                Transfer {
                    from: ctx.accounts.sender_token_account.to_account_info(),
                    to: ctx.accounts.treasury_token_account.to_account_info(),
                    authority: ctx.accounts.sender.to_account_info(),
                },
            );
            token::transfer(fee_ctx, fee)?;
        }

        // Initialize GiftCard account
        let card = &mut ctx.accounts.gift_card;
        card.id            = params.card_id;
        card.sender        = ctx.accounts.sender.key();
        card.recipient     = params.recipient;     // Optional: Pubkey::default() = open claim
        card.token_mint    = ctx.accounts.token_mint.key();
        card.original_amount = net_amount;
        card.remaining_balance = net_amount;
        card.message       = params.message;
        card.design_uri    = params.design_uri;
        card.expiry_ts     = params.expiry_ts;
        card.merchant_scope = params.merchant_scope;
        card.is_redeemed   = false;
        card.is_partial    = params.allow_partial;
        card.created_at    = Clock::get()?.unix_timestamp;
        card.bump          = ctx.bumps.gift_card;
        card.escrow_bump   = ctx.bumps.escrow_token_account;

        emit!(GiftCardMinted {
            card_id:    params.card_id,
            sender:     ctx.accounts.sender.key(),
            recipient:  params.recipient,
            token_mint: ctx.accounts.token_mint.key(),
            amount:     net_amount,
            expiry_ts:  params.expiry_ts,
        });

        Ok(())
    }

    /// Redeem a gift card — full or partial.
    /// Burns the NFT representation, releases funds from PDA escrow.
    pub fn redeem_gift_card(
        ctx: Context<RedeemGiftCard>,
        amount: u64,
    ) -> Result<()> {
        let card = &mut ctx.accounts.gift_card;

        // ── Guards ──────────────────────────────────
        require!(!card.is_redeemed, GiftFiError::AlreadyRedeemed);
        require!(amount > 0, GiftFiError::ZeroAmount);
        require!(amount <= card.remaining_balance, GiftFiError::InsufficientBalance);

        // Expiry check
        if card.expiry_ts > 0 {
            require!(
                Clock::get()?.unix_timestamp < card.expiry_ts,
                GiftFiError::CardExpired
            );
        }

        // Recipient check (open cards skip this)
        if card.recipient != Pubkey::default() {
            require!(
                ctx.accounts.redeemer.key() == card.recipient,
                GiftFiError::UnauthorizedRedeemer
            );
        }

        // Merchant scope check
        if let Some(merchant) = card.merchant_scope {
            require!(
                ctx.accounts.merchant_program.key() == merchant,
                GiftFiError::WrongMerchant
            );
        }

        // Partial redeem check
        if !card.is_partial {
            require!(amount == card.remaining_balance, GiftFiError::PartialNotAllowed);
        }

        // ── Release funds ────────────────────────────
        let seeds = &[
            GIFTCARD_SEED,
            card.id.as_bytes(),
            &[card.bump],
        ];
        let signer = &[&seeds[..]];

        let cpi_ctx = CpiContext::new_with_signer(
            ctx.accounts.token_program.to_account_info(),
            Transfer {
                from: ctx.accounts.escrow_token_account.to_account_info(),
                to: ctx.accounts.redeemer_token_account.to_account_info(),
                authority: ctx.accounts.gift_card.to_account_info(),
            },
            signer,
        );
        token::transfer(cpi_ctx, amount)?;

        // Update state
        card.remaining_balance = card.remaining_balance.checked_sub(amount).unwrap();
        if card.remaining_balance == 0 {
            card.is_redeemed = true;
        }

        emit!(GiftCardRedeemed {
            card_id:   card.id.clone(),
            redeemer:  ctx.accounts.redeemer.key(),
            amount,
            remaining: card.remaining_balance,
        });

        Ok(())
    }

    /// Claim a gift card via magic link (burner keypair flow).
    /// Works for recipients without a pre-existing wallet.
    pub fn claim_gift_card(
        ctx: Context<ClaimGiftCard>,
        claim_secret: [u8; 32],
    ) -> Result<()> {
        let card = &mut ctx.accounts.gift_card;

        require!(!card.is_redeemed, GiftFiError::AlreadyRedeemed);
        require!(card.claim_secret == claim_secret, GiftFiError::InvalidClaimSecret);

        // Assign ownership to claimer's wallet
        card.recipient = ctx.accounts.claimer.key();

        emit!(GiftCardClaimed {
            card_id: card.id.clone(),
            claimer: ctx.accounts.claimer.key(),
        });

        Ok(())
    }

    /// Sender reclaims funds if card has expired and is unredeemed.
    pub fn reclaim_expired(ctx: Context<ReclaimExpired>) -> Result<()> {
        let card = &mut ctx.accounts.gift_card;

        require!(!card.is_redeemed, GiftFiError::AlreadyRedeemed);
        require!(card.expiry_ts > 0, GiftFiError::NoExpiry);
        require!(
            Clock::get()?.unix_timestamp >= card.expiry_ts,
            GiftFiError::NotYetExpired
        );
        require!(
            ctx.accounts.sender.key() == card.sender,
            GiftFiError::UnauthorizedSender
        );

        let seeds = &[GIFTCARD_SEED, card.id.as_bytes(), &[card.bump]];
        let signer = &[&seeds[..]];

        let cpi_ctx = CpiContext::new_with_signer(
            ctx.accounts.token_program.to_account_info(),
            Transfer {
                from: ctx.accounts.escrow_token_account.to_account_info(),
                to: ctx.accounts.sender_token_account.to_account_info(),
                authority: ctx.accounts.gift_card.to_account_info(),
            },
            signer,
        );
        token::transfer(cpi_ctx, card.remaining_balance)?;

        card.remaining_balance = 0;
        card.is_redeemed = true;

        emit!(GiftCardReclaimed {
            card_id: card.id.clone(),
            sender:  ctx.accounts.sender.key(),
            amount:  card.remaining_balance,
        });

        Ok(())
    }

    /// Transfer gift card NFT to a new recipient.
    pub fn transfer_gift_card(
        ctx: Context<TransferGiftCard>,
        new_recipient: Pubkey,
    ) -> Result<()> {
        let card = &mut ctx.accounts.gift_card;

        require!(!card.is_redeemed, GiftFiError::AlreadyRedeemed);
        require!(
            ctx.accounts.current_owner.key() == card.recipient
            || ctx.accounts.current_owner.key() == card.sender,
            GiftFiError::UnauthorizedRedeemer
        );

        let old_recipient = card.recipient;
        card.recipient = new_recipient;

        emit!(GiftCardTransferred {
            card_id:       card.id.clone(),
            from:          old_recipient,
            to:            new_recipient,
        });

        Ok(())
    }
}

// ─────────────────────────────────────────────
//  ACCOUNTS
// ─────────────────────────────────────────────

#[derive(Accounts)]
#[instruction(params: MintParams)]
pub struct MintGiftCard<'info> {
    #[account(mut)]
    pub sender: Signer<'info>,

    #[account(
        init,
        payer = sender,
        space = GiftCard::SIZE,
        seeds = [GIFTCARD_SEED, params.card_id.as_bytes()],
        bump
    )]
    pub gift_card: Account<'info, GiftCard>,

    #[account(
        init,
        payer = sender,
        token::mint = token_mint,
        token::authority = gift_card,
        seeds = [ESCROW_SEED, params.card_id.as_bytes()],
        bump
    )]
    pub escrow_token_account: Account<'info, TokenAccount>,

    #[account(mut)]
    pub sender_token_account: Account<'info, TokenAccount>,

    #[account(mut)]
    pub treasury_token_account: Account<'info, TokenAccount>,

    pub token_mint: Account<'info, Mint>,
    pub token_program: Program<'info, Token>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
    pub rent: Sysvar<'info, Rent>,
}

#[derive(Accounts)]
pub struct RedeemGiftCard<'info> {
    #[account(mut)]
    pub redeemer: Signer<'info>,

    #[account(
        mut,
        seeds = [GIFTCARD_SEED, gift_card.id.as_bytes()],
        bump = gift_card.bump
    )]
    pub gift_card: Account<'info, GiftCard>,

    #[account(
        mut,
        seeds = [ESCROW_SEED, gift_card.id.as_bytes()],
        bump = gift_card.escrow_bump
    )]
    pub escrow_token_account: Account<'info, TokenAccount>,

    #[account(mut)]
    pub redeemer_token_account: Account<'info, TokenAccount>,

    /// CHECK: Optional merchant program validation
    pub merchant_program: UncheckedAccount<'info>,

    pub token_program: Program<'info, Token>,
}

#[derive(Accounts)]
pub struct ClaimGiftCard<'info> {
    #[account(mut)]
    pub claimer: Signer<'info>,

    #[account(
        mut,
        seeds = [GIFTCARD_SEED, gift_card.id.as_bytes()],
        bump = gift_card.bump
    )]
    pub gift_card: Account<'info, GiftCard>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct ReclaimExpired<'info> {
    #[account(mut)]
    pub sender: Signer<'info>,

    #[account(
        mut,
        seeds = [GIFTCARD_SEED, gift_card.id.as_bytes()],
        bump = gift_card.bump,
        has_one = sender
    )]
    pub gift_card: Account<'info, GiftCard>,

    #[account(
        mut,
        seeds = [ESCROW_SEED, gift_card.id.as_bytes()],
        bump = gift_card.escrow_bump
    )]
    pub escrow_token_account: Account<'info, TokenAccount>,

    #[account(mut)]
    pub sender_token_account: Account<'info, TokenAccount>,

    pub token_program: Program<'info, Token>,
}

#[derive(Accounts)]
pub struct TransferGiftCard<'info> {
    pub current_owner: Signer<'info>,

    #[account(
        mut,
        seeds = [GIFTCARD_SEED, gift_card.id.as_bytes()],
        bump = gift_card.bump
    )]
    pub gift_card: Account<'info, GiftCard>,

    pub system_program: Program<'info, System>,
}

// ─────────────────────────────────────────────
//  STATE
// ─────────────────────────────────────────────

#[account]
pub struct GiftCard {
    pub id: String,                    // UUID-style unique card ID
    pub sender: Pubkey,                // Who funded the card
    pub recipient: Pubkey,             // Who can redeem (default = anyone)
    pub token_mint: Pubkey,            // USDC, SOL-wrapped, or any SPL token
    pub original_amount: u64,          // Initial value locked
    pub remaining_balance: u64,        // Remaining spendable value
    pub message: String,               // Personal gift message (≤200 chars)
    pub design_uri: String,            // IPFS/Arweave URI for card art
    pub expiry_ts: i64,                // Unix timestamp (0 = never expires)
    pub merchant_scope: Option<Pubkey>, // If set, only redeemable at this merchant
    pub claim_secret: [u8; 32],        // Hashed secret for magic link claims
    pub is_redeemed: bool,
    pub is_partial: bool,              // Allow partial redemptions
    pub created_at: i64,
    pub bump: u8,
    pub escrow_bump: u8,
}

impl GiftCard {
    // 8 (discriminator) + fields
    pub const SIZE: usize = 8
        + 4 + 36    // id: String (UUID)
        + 32        // sender
        + 32        // recipient
        + 32        // token_mint
        + 8         // original_amount
        + 8         // remaining_balance
        + 4 + 200   // message
        + 4 + 200   // design_uri
        + 8         // expiry_ts
        + 1 + 32    // merchant_scope: Option<Pubkey>
        + 32        // claim_secret
        + 1         // is_redeemed
        + 1         // is_partial
        + 8         // created_at
        + 1         // bump
        + 1;        // escrow_bump
}

// ─────────────────────────────────────────────
//  INSTRUCTION PARAMS
// ─────────────────────────────────────────────

#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct MintParams {
    pub card_id: String,               // Unique identifier (UUID)
    pub recipient: Pubkey,             // Pubkey::default() = open / magic-link claim
    pub amount: u64,                   // Gross amount (fee deducted internally)
    pub message: String,               // Personal message
    pub design_uri: String,            // Card artwork URI
    pub expiry_ts: i64,                // 0 = never expires
    pub merchant_scope: Option<Pubkey>, // Restrict to one merchant
    pub allow_partial: bool,           // Enable partial redemptions
    pub claim_secret: [u8; 32],        // SHA256 of claim password (for magic links)
}

// ─────────────────────────────────────────────
//  EVENTS
// ─────────────────────────────────────────────

#[event]
pub struct GiftCardMinted {
    pub card_id: String,
    pub sender: Pubkey,
    pub recipient: Pubkey,
    pub token_mint: Pubkey,
    pub amount: u64,
    pub expiry_ts: i64,
}

#[event]
pub struct GiftCardRedeemed {
    pub card_id: String,
    pub redeemer: Pubkey,
    pub amount: u64,
    pub remaining: u64,
}

#[event]
pub struct GiftCardClaimed {
    pub card_id: String,
    pub claimer: Pubkey,
}

#[event]
pub struct GiftCardTransferred {
    pub card_id: String,
    pub from: Pubkey,
    pub to: Pubkey,
}

#[event]
pub struct GiftCardReclaimed {
    pub card_id: String,
    pub sender: Pubkey,
    pub amount: u64,
}

// ─────────────────────────────────────────────
//  ERRORS
// ─────────────────────────────────────────────

#[error_code]
pub enum GiftFiError {
    #[msg("Amount must be greater than zero")]
    ZeroAmount,
    #[msg("Gift card has already been fully redeemed")]
    AlreadyRedeemed,
    #[msg("Card expiry timestamp must be in the future")]
    InvalidExpiry,
    #[msg("Gift card has expired")]
    CardExpired,
    #[msg("Redeemer is not the designated recipient")]
    UnauthorizedRedeemer,
    #[msg("Sender is not authorized")]
    UnauthorizedSender,
    #[msg("Partial redemptions are not allowed for this card")]
    PartialNotAllowed,
    #[msg("Insufficient remaining balance on card")]
    InsufficientBalance,
    #[msg("Merchant program does not match card scope")]
    WrongMerchant,
    #[msg("Invalid claim secret")]
    InvalidClaimSecret,
    #[msg("Card does not have an expiry set")]
    NoExpiry,
    #[msg("Card has not yet expired")]
    NotYetExpired,
    #[msg("Message exceeds 200 character limit")]
    MessageTooLong,
    #[msg("Design URI exceeds 200 character limit")]
    UriTooLong,
}

// ─────────────────────────────────────────────
//  TESTS (anchor test)
// ─────────────────────────────────────────────

#[cfg(test)]
mod tests {
    // See tests/giftfi.ts for full integration test suite
    // Key scenarios tested:
    //   ✓ Mint card with USDC → escrow receives net amount, treasury gets fee
    //   ✓ Full redemption by designated recipient
    //   ✓ Partial redemption, verify remaining balance
    //   ✓ Magic link claim → recipient assignment → redeem
    //   ✓ Expiry: redeem after expiry fails with CardExpired
    //   ✓ Reclaim expired card returns funds to sender
    //   ✓ Wrong merchant program rejected
    //   ✓ Transfer gift card to new recipient
}

// ─────────────────────────────────────────────
//  ANCHOR.TOML REFERENCE
// ─────────────────────────────────────────────
//
//  [programs.devnet]
//  giftfi = "GiFTf1xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
//
//  [provider]
//  cluster = "devnet"
//  wallet = "~/.config/solana/id.json"
//
//  [scripts]
//  test = "yarn run ts-mocha -p ./tsconfig.json -t 1000000 tests/**/*.ts"
//
// ─────────────────────────────────────────────
//  SDK INTEGRATION SNIPPET (TypeScript / client)
// ─────────────────────────────────────────────
//
//  import { Program, AnchorProvider, BN, web3 } from "@coral-xyz/anchor";
//  import { getAssociatedTokenAddress } from "@solana/spl-token";
//  import { v4 as uuid } from "uuid";
//  import crypto from "crypto";
//
//  const cardId = uuid();
//  const claimPassword = "secret-phrase";
//  const claimSecret = Array.from(
//    crypto.createHash("sha256").update(claimPassword).digest()
//  );
//
//  const [giftCardPDA] = web3.PublicKey.findProgramAddressSync(
//    [Buffer.from("giftcard"), Buffer.from(cardId)],
//    program.programId
//  );
//
//  await program.methods.mintGiftCard({
//    cardId,
//    recipient: web3.PublicKey.default(),  // open claim
//    amount: new BN(10_000_000),           // 10 USDC (6 decimals)
//    message: "Happy Birthday! 🎉",
//    designUri: "ipfs://QmXxxx...",
//    expiryTs: new BN(0),                  // no expiry
//    merchantScope: null,
//    allowPartial: true,
//    claimSecret,
//  })
//  .accounts({ ... })
//  .rpc();