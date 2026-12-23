import { encoder } from "./encoder";
import { secretHints } from "./secret-hint";

const LEARN_MORE = "Learn more: https://docs.stripe.com/webhooks/signature";

type DebugMetadata = {
	secret?: string | null;
	destination?: string | null;
	payload?: string | null;
};

/**
 * Explains a signature mismatch using the debug metadata Stripe may add to the
 * `stripe-signature` header: a masked copy of the signing secret (`secret`),
 * the webhook endpoint ID (`destination`) and the last four bytes of the
 * SHA-256 hash of the body (`payload`).
 *
 * Ported from stripe-node v23.4.0. The messages are the same.
 *
 * @param header - The value of the `stripe-signature` HTTP header
 * @param payload - The decoded request body that failed verification
 * @param key - The key that was used for verification
 * @returns A diagnostic message, or `null` if the metadata is absent or does
 *   not explain the mismatch
 */
export async function describeSignatureMismatch(
	header: string,
	payload: string,
	key: CryptoKey,
): Promise<string | null> {
	const metadata = parseDebugMetadata(header);

	const secretMessage = describeMismatchedSecret(metadata, key);
	if (secretMessage) return secretMessage;

	if (!metadata.payload) return null;

	try {
		const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(payload)));
		return describeMismatchedPayload(metadata.payload, hash);
	} catch {
		// Fall back to the generic message.
		return null;
	}
}

function describeMismatchedSecret(metadata: DebugMetadata, key: CryptoKey): string | null {
	// Only keys from `importKeyFromWebhookSecret` have a hint to compare with.
	const hint = secretHints.get(key);
	const maskedSecret = metadata.secret ?? "";

	if (
		!hint ||
		!maskedSecret.includes("*") ||
		(hint.length === maskedSecret.length && hint.suffix === maskedSecret.slice(-4))
	) {
		return null;
	}

	let dashboardUrl = "https://dashboard.stripe.com/webhooks";
	if (metadata.destination) {
		dashboardUrl += `/${encodeURIComponent(metadata.destination)}`;
	}

	return (
		"Webhook signature verification failed. This request may not have originated from Stripe.\n\n" +
		`The signing secret you provided is ${hint.length} characters long and ends in \`${hint.suffix}\`. ` +
		`However, the signing secret for this destination is ${maskedSecret.length} characters long ` +
		`and looks like \`${maskedSecret}\`. Ensure you're using the signing secret for this ` +
		`destination, as shown on the Dashboard: ${dashboardUrl}\n\n` +
		LEARN_MORE
	);
}

function describeMismatchedPayload(expectedHash: string, hash: Uint8Array): string | null {
	const actualHash = Array.from(hash.slice(-4), (byte) => byte.toString(16).padStart(2, "0")).join(
		"",
	);
	if (expectedHash === actualHash) return null;

	return (
		"Webhook signature verification failed.\n\n" +
		"The request body you passed to this function differs from the request body sent by Stripe " +
		"to this webhook destination.\n" +
		`The SHA-256 hash of the body should end in \`${expectedHash}\`. However, ` +
		`the SHA-256 hash of the body you provided ends in \`${actualHash}\`.\n\n` +
		"Make sure your code does not reformat or otherwise alter the raw HTTP request body " +
		"before passing it to this function.\n\n" +
		LEARN_MORE
	);
}

function parseDebugMetadata(header: string): DebugMetadata {
	// For each metadata key, keep the first value found in the header.
	const metadata: DebugMetadata = {};

	for (const item of header.split(/,\s*/)) {
		const separator = item.indexOf("=");
		const key = separator === -1 ? item : item.slice(0, separator);

		if (
			(key === "secret" || key === "destination" || key === "payload") &&
			!Object.hasOwn(metadata, key)
		) {
			metadata[key] = toSafeValue(separator === -1 ? null : item.slice(separator + 1));
		}
	}

	if (metadata.payload) {
		metadata.payload = /^[0-9a-fA-F]{8}$/.test(metadata.payload)
			? metadata.payload.toLowerCase()
			: null;
	}

	return metadata;
}

// The header is controlled by the sender, so only short, well-formed values
// may end up in an error message.
function toSafeValue(value: string | null): string | null {
	if (value === null || value.length > 100) return null;

	try {
		// Throws on unpaired UTF-16 surrogates.
		encodeURIComponent(value);
		return value.trim() || null;
	} catch {
		return null;
	}
}
