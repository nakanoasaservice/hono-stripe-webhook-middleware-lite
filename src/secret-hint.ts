/**
 * What is remembered about a webhook secret in order to explain a signature
 * mismatch: its length and its last four characters, never the secret itself.
 */
export type SecretHint = {
	length: number;
	suffix: string;
};

/**
 * Hints for the keys created by `importKeyFromWebhookSecret`.
 *
 * The keys are not extractable, so this is the only way `verifyHeader` can
 * compare the secret in use with the masked secret Stripe reports in the
 * `stripe-signature` header.
 */
export const secretHints: WeakMap<CryptoKey, SecretHint> = new WeakMap();
