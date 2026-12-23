import Stripe from "stripe";
import { describe, expect, it } from "vite-plus/test";

import { importKeyFromWebhookSecret, WebhookSecretImportError } from "../src/key.ts";
import { verifyHeader } from "../src/verify.ts";

const EVENT_PAYLOAD_STRING = JSON.stringify({ id: "evt_test_webhook", object: "event" }, null, 2);

describe("importKeyFromWebhookSecret", () => {
	it("should raise a WebhookSecretImportError when the signing secret is blank or nullish", async () => {
		const blankSecrets = ["", " ", "\t", "\r", "\n", "\f", "\v", " \t\r\n\f\v", null, undefined];

		for (const secret of blankSecrets) {
			const error: unknown = await importKeyFromWebhookSecret(secret as string).catch(
				(e: unknown) => e,
			);

			expect(error).toBeInstanceOf(WebhookSecretImportError);
			expect((error as Error).message).toMatch(
				/No webhook secret value was provided\. It should start with `whsec_`/,
			);
		}
	});

	it("should preserve surrounding whitespace in the signing secret", async () => {
		const secret = " \twhsec_test_secret\r\n";
		const header = await Stripe.webhooks.generateTestHeaderStringAsync({
			payload: EVENT_PAYLOAD_STRING,
			secret,
		});

		await expect(
			verifyHeader(EVENT_PAYLOAD_STRING, header, await importKeyFromWebhookSecret(secret)),
		).resolves.toBeUndefined();
	});

	it("should accept a non-breaking-space-only signing secret", async () => {
		const secret = "\u00a0";
		const header = await Stripe.webhooks.generateTestHeaderStringAsync({
			payload: EVENT_PAYLOAD_STRING,
			secret,
		});

		await expect(
			verifyHeader(EVENT_PAYLOAD_STRING, header, await importKeyFromWebhookSecret(secret)),
		).resolves.toBeUndefined();
	});
});
