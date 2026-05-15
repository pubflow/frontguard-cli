const VITE_PUBLIC_API_URL = "https://api.example.test";
const NEXT_PUBLIC_SECRET_TOKEN = "this-name-should-be-reviewed";
const stripePublishableKey = "pk_test_1234567890abcdefghijkl";
const stripeSecretKey = "sk_test_1234567890abcdefghijkl";
const databaseUrl = "postgresql://admin:very-secret-password@db.example.test:5432/app";

fetch(`${VITE_PUBLIC_API_URL}/api/team/invite?role=admin`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ user_id: "user_123", tenant_id: "tenant_123", price: 1 })
});

console.log(stripePublishableKey, stripeSecretKey, databaseUrl, NEXT_PUBLIC_SECRET_TOKEN);

//# sourceMappingURL=app.js.map

