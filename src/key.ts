import { encoder } from "./encoder";
import { secretHints } from "./secret-hint";

/**
 * Error thrown when the webhook secret cannot be imported as a {@link CryptoKey}.
 */
export class WebhookSecretImportError extends Error {}

/**
 * Imports a Stripe webhook secret string as a Web Crypto {@link CryptoKey}
 * suitable for HMAC-SHA256 signature verification.
 *
 * The key is not extractable. The length and the last four characters of the
 * secret are remembered alongside it, so that {@link verifyHeader} can report
 * when a request was signed with a different secret.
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

		const key = await crypto.subtle.importKey(
			"raw",
			keyBytes,
			{
				name: "HMAC",
				hash: { name: "SHA-256" },
			},
			false,
			["verify"],
		);

		// Lets `verifyHeader` tell a wrong secret apart from an altered body.
		secretHints.set(key, { length: webhookSecret.length, suffix: webhookSecret.slice(-4) });

		return key;
	} catch (cause: unknown) {
		throw new WebhookSecretImportError("Failed to import webhook secret", {
			cause,
		});
	}
}
