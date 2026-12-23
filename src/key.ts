import { encoder } from "./encoder";

/**
 * Error thrown when the webhook secret cannot be imported as a {@link CryptoKey}.
 */
export class WebhookSecretImportError extends Error {}

/**
 * Imports a Stripe webhook secret string as a Web Crypto {@link CryptoKey}
 * suitable for HMAC-SHA256 signature verification.
 *
 * @param webhookSecret - The Stripe webhook signing secret (e.g. `"whsec_..."`)
 * @returns A {@link CryptoKey} configured for HMAC-SHA256 verification
 * @throws {@link WebhookSecretImportError} If the secret is blank or the key
 *   import fails
 */
export async function importKeyFromWebhookSecret(webhookSecret: string): Promise<CryptoKey> {
	// Same rule as the Stripe SDK: reject a secret that is empty, nullish or made
	// up only of ASCII whitespace instead of using it as an HMAC key.
	if (!webhookSecret || /^[ \t\r\n\f\v]*$/.test(webhookSecret)) {
		throw new WebhookSecretImportError(
			"No webhook secret value was provided. It should start with `whsec_`",
		);
	}

	try {
		const keyBytes = encoder.encode(webhookSecret);

		return await crypto.subtle.importKey(
			"raw",
			keyBytes,
			{
				name: "HMAC",
				hash: { name: "SHA-256" },
			},
			false,
			["verify"],
		);
	} catch (cause: unknown) {
		throw new WebhookSecretImportError("Failed to import webhook secret", {
			cause,
		});
	}
}
