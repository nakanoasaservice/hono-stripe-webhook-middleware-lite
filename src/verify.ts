import { describeSignatureMismatch } from "./diagnostics";
import { encoder } from "./encoder";

/**
 * Error thrown when Stripe webhook signature verification fails.
 *
 * This can occur when:
 * - The signature header is missing or malformed
 * - The timestamp is outside the tolerance window (replay attack protection)
 * - No signature matches the expected HMAC digest
 *
 * In the last case the message names the likely cause (a different signing
 * secret or an altered request body) when Stripe includes debug metadata in
 * the header. Such a message contains the last four characters of your
 * signing secret, so log it rather than sending it back to the client.
 */
export class SignatureVerificationError extends Error {}

/**
 * Verifies a Stripe webhook signature header against the request payload
 * using the Web Crypto API.
 *
 * @param payload - The raw request body as a string or {@link BufferSource}
 * @param signatureHeader - The value of the `stripe-signature` HTTP header
 * @param key - A {@link CryptoKey} derived from the webhook secret
 *   (see {@link importKeyFromWebhookSecret})
 * @param tolerance - Maximum allowed age of the timestamp in seconds
 *   (defaults to `300`, i.e. 5 minutes). Pass `0` to skip the timestamp
 *   check, which is only appropriate for tests or offline processing
 * @param receivedAt - The time the request was received in milliseconds since
 *   epoch (defaults to `Date.now()`)
 * @throws {@link SignatureVerificationError} If verification fails
 */
export async function verifyHeader(
	payload: string | BufferSource,
	signatureHeader: string,
	key: CryptoKey,
	tolerance: number = 300,
	receivedAt: number = Date.now(),
): Promise<void> {
	const parsedHeader = parseHeader(signatureHeader, "v1");

	const timestampAge = Math.floor(receivedAt / 1000) - parsedHeader.timestamp;
	if (tolerance > 0 && timestampAge > tolerance) {
		throw new SignatureVerificationError("Timestamp outside the tolerance zone");
	}

	const decodedPayload = typeof payload === "string" ? payload : decodePayload(payload);
	const messageBytes = encoder.encode(`${parsedHeader.timestamp}.${decodedPayload}`);

	for (const sig of parsedHeader.signatures) {
		// Stripe sends an HMAC-SHA256 digest as 64 lowercase hex digits. Anything
		// else can never match, so skip it instead of decoding it leniently.
		if (!SIGNATURE_PATTERN.test(sig)) continue;

		const isValid = await crypto.subtle.verify("HMAC", key, hexToBytes(sig), messageBytes);
		if (isValid) return;
	}

	// When Stripe includes debug metadata in the header, say whether the secret
	// or the body is the likely culprit instead of the generic message.
	throw new SignatureVerificationError(
		(await describeSignatureMismatch(signatureHeader, decodedPayload, key)) ??
			"No signatures found matching the expected signature for payload",
	);
}

const SIGNATURE_PATTERN = /^[0-9a-f]{64}$/;

// The return type is inferred on purpose: `Uint8Array<ArrayBuffer>` cannot be
// written for TypeScript < 5.7, and this source is published to JSR as-is.
function hexToBytes(hex: string) {
	const bytes = new Uint8Array(hex.length / 2);
	for (let i = 0; i < bytes.length; i++) {
		bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
	}
	return bytes;
}

type WebhookParsedHeader = {
	signatures: string[];
	timestamp: number;
};

function parseHeader(header: string, scheme: string): WebhookParsedHeader {
	if (!header) {
		throw new SignatureVerificationError("No stripe-signature header value was provided");
	}

	const parsedHeader = header.split(",").reduce<WebhookParsedHeader>(
		(accum, item) => {
			const [k, v] = item.split("=") as [string, string];

			if (k === "t") {
				accum.timestamp = parseInt(v, 10);
			}

			if (k === scheme) {
				accum.signatures.push(v);
			}

			return accum;
		},
		{
			timestamp: -1,
			signatures: [],
		},
	);

	if (parsedHeader.timestamp === -1) {
		throw new SignatureVerificationError("Unable to extract timestamp and signatures from header");
	}

	if (!parsedHeader.signatures.length) {
		throw new SignatureVerificationError("No signatures found with expected scheme");
	}

	return parsedHeader;
}

const decoder = new TextDecoder();
function decodePayload(payload: BufferSource): string {
	try {
		return decoder.decode(payload);
	} catch (cause) {
		throw new SignatureVerificationError(
			"Webhook payload must be provided as a string or a Buffer",
			{ cause },
		);
	}
}
