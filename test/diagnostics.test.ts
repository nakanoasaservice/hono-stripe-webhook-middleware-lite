import Stripe from "stripe";
import { afterEach, describe, expect, it, vi } from "vite-plus/test";

import { importKeyFromWebhookSecret } from "../src/key.ts";
import { SignatureVerificationError, verifyHeader } from "../src/verify.ts";

// Ported from the signature diagnostics tests of stripe-node v23.4.0:
// https://github.com/stripe/stripe-node/blob/v23.4.0/test/Webhook.spec.ts

const EVENT_PAYLOAD_STRING = JSON.stringify({ id: "evt_test_webhook", object: "event" }, null, 2);
const SECRET = "whsec_test_secret";
const GENERIC_MESSAGE = "No signatures found matching the expected signature for payload";

type Metadata = Record<string, string | null>;

async function generateHeader(
	metadata: Metadata,
	opts: Partial<Stripe.WebhookTestHeaderOptions> = {},
): Promise<string> {
	let header = await Stripe.webhooks.generateTestHeaderStringAsync({
		payload: EVENT_PAYLOAD_STRING,
		secret: SECRET,
		...opts,
	});
	for (const [key, value] of Object.entries(metadata)) {
		if (value !== null) {
			header += `,${key}=${value}`;
		}
	}
	return header;
}

async function verificationError(
	payload: string | BufferSource,
	header: string,
	secret: string,
): Promise<Error> {
	const key = await importKeyFromWebhookSecret(secret);
	const error: unknown = await verifyHeader(payload, header, key).catch((e: unknown) => e);

	expect(error).toBeInstanceOf(SignatureVerificationError);
	return error as Error;
}

describe("signature mismatch diagnostics", () => {
	afterEach(() => {
		vi.restoreAllMocks();
	});

	it("should diagnose signing secret mismatches", async () => {
		const maskedSecret = "whsec_****************************1q84";
		const secret = "whsec_abcdefghijklmnopqrstuvwxyz";
		const cases: [string, string, string | null, string, string][] = [
			// A mismatched secret links to the supplied destination.
			[secret, maskedSecret, "we_example", "wxyz", "/we_example"],
			// A missing destination uses the bare Dashboard URL.
			[secret, maskedSecret, null, "wxyz", ""],
			// Unpaired surrogates are ignored, including a later duplicate destination.
			[secret, maskedSecret, "\ud800", "wxyz", ""],
			[secret, maskedSecret, "\udfff", "wxyz", ""],
			[secret, maskedSecret, "\ud800,destination=we_example", "wxyz", ""],
			// A matching suffix is not enough if the lengths differ.
			["short1q84", maskedSecret, null, "1q84", ""],
			// A mostly unmasked value still reveals only the last four secret characters.
			[secret, "whsec_*bcdefghijklmnopqrstuvwxyZ", null, "wxyz", ""],
			// A secret shorter than four characters is shown in full.
			["abc", "*", null, "abc", ""],
		];

		for (const [suppliedSecret, masked, destination, suffix, dashboardPath] of cases) {
			const header = await generateHeader(
				{ secret: masked, destination, payload: "00000000" },
				{ signature: "bad_signature" },
			);
			const expected = `Webhook signature verification failed. This request may not have originated from Stripe.

The signing secret you provided is ${suppliedSecret.length} characters long and ends in \`${suffix}\`. However, the signing secret for this destination is ${masked.length} characters long and looks like \`${masked}\`. Ensure you're using the signing secret for this destination, as shown on the Dashboard: https://dashboard.stripe.com/webhooks${dashboardPath}

Learn more: https://docs.stripe.com/webhooks/signature`;

			const error = await verificationError(EVENT_PAYLOAD_STRING, header, suppliedSecret);
			expect(error.message).toBe(expected);
		}
	});

	it("should diagnose changes to the raw request body", async () => {
		// User supplies the original body with an extra trailing space.
		const payload = `${EVENT_PAYLOAD_STRING} `;
		const expected = `Webhook signature verification failed.

The request body you passed to this function differs from the request body sent by Stripe to this webhook destination.
The SHA-256 hash of the body should end in \`141b998e\`. However, the SHA-256 hash of the body you provided ends in \`73baa202\`.

Make sure your code does not reformat or otherwise alter the raw HTTP request body before passing it to this function.

Learn more: https://docs.stripe.com/webhooks/signature`;
		const header = await generateHeader({
			secret: "whsec_*******cret",
			payload: "141B998E",
		});

		const error = await verificationError(Buffer.from(payload), header, SECRET);
		expect(error.message).toBe(expected);
	});

	it("should retain the generic error for matching metadata and compare only the final four secret characters", async () => {
		const cases: [Metadata, string][] = [
			[{ secret: "whsec_*******cret", payload: "141b998e" }, SECRET],
			[{ secret: "other_*******cret", payload: "141b998e" }, SECRET],
			[{ secret: "whsec_*bcdefghijklmnopqrstuvwxyz" }, "whsec_abcdefghijklmnopqrstuvwxyz"],
			[{ secret: "*" }, "*"],
		];

		for (const [metadata, secret] of cases) {
			const header = await generateHeader(metadata, { signature: "bad_signature" });

			const error = await verificationError(EVENT_PAYLOAD_STRING, header, secret);
			expect(error.message).toBe(GENERIC_MESSAGE);
		}
	});

	it("should retain the generic error for unusable secret metadata", async () => {
		for (const secret of ["unmasked", "*".repeat(101), ",secret=whsec_*******abcd"]) {
			const header = await generateHeader(
				{ secret, payload: "141b998e" },
				{ signature: "bad_signature" },
			);

			const error = await verificationError(EVENT_PAYLOAD_STRING, header, SECRET);
			expect(error.message).toBe(GENERIC_MESSAGE);
		}
	});

	it("should retain the generic error for unusable payload metadata", async () => {
		for (const payload of [
			"1234567",
			"123456789",
			"not-hex!",
			"a".repeat(101),
			",payload=00000000",
		]) {
			const header = await generateHeader(
				{ secret: "whsec_*******cret", payload },
				{ signature: "bad_signature" },
			);

			const error = await verificationError(EVENT_PAYLOAD_STRING, header, SECRET);
			expect(error.message).toBe(GENERIC_MESSAGE);
		}
	});

	it("should retain the generic error when there is no debug metadata", async () => {
		const header = await generateHeader({}, { signature: "bad_signature" });

		const error = await verificationError(EVENT_PAYLOAD_STRING, header, SECRET);
		expect(error.message).toBe(GENERIC_MESSAGE);
	});

	it("should not diagnose secret mismatches for keys that were not created by importKeyFromWebhookSecret", async () => {
		// Nothing is known about the secret behind such a key, so only the body can be diagnosed.
		const key = await crypto.subtle.importKey(
			"raw",
			new TextEncoder().encode("whsec_abcdefghijklmnopqrstuvwxyz"),
			{ name: "HMAC", hash: "SHA-256" },
			false,
			["verify"],
		);
		const header = await generateHeader(
			{ secret: "whsec_****************************1q84", payload: "141b998e" },
			{ signature: "bad_signature" },
		);

		await expect(verifyHeader(EVENT_PAYLOAD_STRING, header, key)).rejects.toThrow(GENERIC_MESSAGE);
	});

	it("should ignore conflicting debug metadata when a signature is valid", async () => {
		const header = await generateHeader({
			secret: "*abcd",
			destination: "\ud800",
			payload: "00000000",
		});
		const key = await importKeyFromWebhookSecret(SECRET);
		// Valid signatures must not hash diagnostic payloads.
		const digest = vi.spyOn(crypto.subtle, "digest");

		await expect(verifyHeader(EVENT_PAYLOAD_STRING, header, key)).resolves.toBeUndefined();
		expect(digest).not.toHaveBeenCalled();
	});

	it("should not let conflicting debug metadata replace a timestamp error", async () => {
		const receivedAt = 20000000;
		const header = await generateHeader(
			{ secret: "*abcd", payload: "00000000" },
			{ timestamp: receivedAt / 1000 - 15 },
		);
		const key = await importKeyFromWebhookSecret(SECRET);

		await expect(verifyHeader(EVENT_PAYLOAD_STRING, header, key, 10, receivedAt)).rejects.toThrow(
			/Timestamp outside the tolerance zone/,
		);
	});

	it("should not let conflicting debug metadata replace a payload type error", async () => {
		const header = await generateHeader({ secret: "*abcd", payload: "00000000" });
		const key = await importKeyFromWebhookSecret(SECRET);

		await expect(verifyHeader({} as Uint8Array, header, key)).rejects.toThrow(
			/Webhook payload must be provided as a string or a Buffer/,
		);
	});
});
