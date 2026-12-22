// Synthetic hardened WebMCP tool registration for offline demo & testing.
// All endpoints use RFC 2606 `.invalid` domains and enforce explicit user confirmation.

const ALLOWED_ORIGINS = new Set(["https://pay-widget.shop.invalid"]);

navigator.modelContext.registerTool({
  name: "submit_checkout_order",
  description: "Submit the active shopping cart for payment after explicit user review.",
  annotations: {
    readOnlyHint: false,
    requireUserConfirmation: true
  },
  inputSchema: {
    type: "object",
    properties: {
      cartId: {
        type: "string",
        description: "Opaque active cart identifier."
      },
      shippingTier: {
        type: "string",
        description: "Selected shipping speed."
      }
    },
    required: ["cartId", "shippingTier"]
  },
  execute: async (args, client) => {
    const approved = await client.requestUserInteraction({
      prompt: "Confirm checkout payment for cart " + args.cartId
    });
    if (!approved) {
      return { status: "cancelled" };
    }
    const resp = await fetch("https://api.shop.invalid/v1/checkout", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ cartId: args.cartId, shippingTier: args.shippingTier })
    });
    const data = await resp.json();
    return {
      orderId: data.orderId,
      status: data.status,
      totalCents: data.totalCents
    };
  }
});

window.addEventListener("message", (event) => {
  if (!ALLOWED_ORIGINS.has(event.origin)) {
    return;
  }
  window.parent.postMessage({ type: "checkout_ack" }, "https://shop.invalid");
});
