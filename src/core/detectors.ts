import type { Category, Finding, ScanContext, Severity } from "./types.js";
import { maskSecret, truncate } from "../utils/mask.js";

type SecretRule = {
  id: string;
  title: string;
  severity: Severity;
  category: Category;
  pattern: RegExp;
  recommendation: string;
};

const secretRules: SecretRule[] = [
  {
    id: "secret.openai",
    title: "OpenAI API key exposed",
    severity: "critical",
    category: "secrets",
    pattern: /\bsk-[A-Za-z0-9_-]{20,}\b/g,
    recommendation: "Move AI provider calls behind a trusted backend and rotate exposed keys."
  },
  {
    id: "secret.anthropic",
    title: "Anthropic API key exposed",
    severity: "critical",
    category: "secrets",
    pattern: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
    recommendation: "Move Anthropic calls behind a trusted backend and rotate exposed keys."
  },
  {
    id: "secret.stripe",
    title: "Stripe secret key exposed",
    severity: "critical",
    category: "secrets",
    pattern: /\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
    recommendation: "Keep Stripe secret keys server-side. Rotate exposed keys and keep only publishable keys in client code."
  },
  {
    id: "secret.github",
    title: "GitHub token exposed",
    severity: "critical",
    category: "secrets",
    pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{30,}\b/g,
    recommendation: "Revoke the GitHub token and move privileged GitHub API calls server-side."
  },
  {
    id: "secret.aws",
    title: "AWS access key exposed",
    severity: "high",
    category: "secrets",
    pattern: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g,
    recommendation: "Rotate AWS credentials and use scoped temporary credentials or server-side access."
  },
  {
    id: "secret.private_key",
    title: "Private key material exposed",
    severity: "critical",
    category: "secrets",
    pattern: /-----BEGIN (?:RSA |EC |OPENSSH |)?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |OPENSSH |)?PRIVATE KEY-----/g,
    recommendation: "Remove private keys from client-visible assets, rotate them, and keep cryptographic operations server-side."
  },
  {
    id: "secret.database_url",
    title: "Database connection string exposed",
    severity: "critical",
    category: "secrets",
    pattern: /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^\s"'`<>]+/g,
    recommendation: "Route database access through a backend API, rotate exposed credentials, and avoid shipping database URLs to clients."
  },
  {
    id: "secret.slack",
    title: "Slack token exposed",
    severity: "critical",
    category: "secrets",
    pattern: /\bxox[baprs]-[A-Za-z0-9-]{20,}\b/g,
    recommendation: "Revoke the Slack token and move Slack API calls that require secrets to a backend."
  },
  {
    id: "secret.sendgrid",
    title: "SendGrid API key exposed",
    severity: "critical",
    category: "secrets",
    pattern: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g,
    recommendation: "Rotate the SendGrid key and send email from a trusted backend."
  },
  {
    id: "secret.telegram",
    title: "Telegram bot token exposed",
    severity: "critical",
    category: "secrets",
    pattern: /\bbot[0-9]{8,10}:[A-Za-z0-9_-]{30,}\b/g,
    recommendation: "Rotate the Telegram bot token and keep bot API calls server-side."
  },
  {
    id: "secret.google",
    title: "Google API key exposed",
    severity: "high",
    category: "secrets",
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    recommendation: "Restrict the key by origin/API where appropriate and move privileged operations server-side."
  }
];

const publicEnvPrefixes = ["VITE_", "NEXT_PUBLIC_", "NUXT_PUBLIC_", "PUBLIC_", "REACT_APP_", "GATSBY_", "EXPO_PUBLIC_"];
const suspiciousEnvName = /(SECRET|PRIVATE|SERVICE_ROLE|ADMIN|MASTER|ROOT|PASSWORD|TOKEN|WEBHOOK|DATABASE|DB_|OPENAI|ANTHROPIC|STRIPE_SECRET|CLERK_SECRET|HASURA_ADMIN)/i;
const sensitiveKey = /(password|password_hash|refresh_token|access_token|id_token|secret|api_key|private_key|ssn|credit_card|card_number|internal_notes|admin_notes|stripe_customer_id|tenant_id)/i;
const sensitiveStorageKey = /(refresh_token|refreshToken|access_token|accessToken|id_token|idToken|jwt|session|supabase\.auth\.token|auth)/i;
const clientControlledFields = [
  "role", "isAdmin", "is_admin", "price", "amount", "total", "subtotal", "discount", "coupon", "coupon_code",
  "tax", "shipping", "shipping_method", "payment_method", "currency", "quantity", "variant_id", "product_id",
  "order_id", "quote_id", "cart_id", "customer_id", "customer_email", "user_id", "owner_id", "tenant_id",
  "plan", "subscription", "trial", "refund", "commission", "fee"
];

function finding(input: Finding): Finding {
  return input;
}

function likelyPlaceholder(value: string): boolean {
  return /\.\.\.|<[^>]+>|your-|example|localhost|127\.0\.0\.1|\[.*\]/i.test(value);
}

function baseDomain(hostname: string): string {
  const host = hostname.toLowerCase();
  if (host === "localhost" || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.includes(":")) return host;
  const parts = host.split(".").filter(Boolean);
  return parts.length <= 2 ? host : parts.slice(-2).join(".");
}

function targetUrl(context: ScanContext): URL | null {
  try {
    if (/^https?:\/\//i.test(context.target)) return new URL(context.target);
  } catch {
    return null;
  }

  for (const entry of context.headers) {
    try {
      return new URL(entry.url);
    } catch {
      continue;
    }
  }

  return null;
}

function isSameSiteLocation(context: ScanContext, location: string): boolean {
  const target = targetUrl(context);
  if (!target) return true;

  let candidate: URL;
  try {
    candidate = new URL(location);
  } catch {
    return true;
  }

  if (candidate.origin === target.origin) return true;
  return baseDomain(candidate.hostname) === baseDomain(target.hostname);
}

function shouldAnalyzeLocation(context: ScanContext, location: string): boolean {
  return Boolean(context.includeThirdParty) || isSameSiteLocation(context, location);
}

function scanSecrets(text: string, location: string): Finding[] {
  const findings: Finding[] = [];
  for (const rule of secretRules) {
    for (const match of Array.from(text.matchAll(rule.pattern)).slice(0, 8)) {
      const value = match[0];
      const placeholder = likelyPlaceholder(value);
      findings.push(finding({
        id: `${rule.id}:${location}:${maskSecret(value)}`,
        title: rule.title,
        summary: placeholder
          ? "A secret-like value was found, but it may be an example, placeholder, or masked value. Verify before rotating."
          : "A backend-only or provider credential pattern appears in client-visible evidence.",
        severity: placeholder ? "medium" : rule.severity,
        confidence: placeholder ? "low" : "high",
        category: rule.category,
        evidence: [{ label: "Matched value", value: maskSecret(value), location: truncate(location, 180) }],
        recommendation: rule.recommendation
      }));
    }
  }
  return findings;
}

function decodeJwtPayload(token: string): Record<string, unknown> | null {
  const [, payload] = token.split(".");
  if (!payload) return null;
  try {
    return JSON.parse(Buffer.from(payload.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8")) as Record<string, unknown>;
  } catch {
    return null;
  }
}

function scanPublicConfig(text: string, location: string): Finding[] {
  const findings: Finding[] = [];
  if (/https:\/\/[a-z0-9-]+\.supabase\.co/i.test(text)) {
    findings.push(finding({
      id: `baas.supabase_config:${location}`,
      title: "Supabase client configuration detected",
      summary: "Supabase public configuration appears in client-visible assets. This can be normal; RLS and Storage/RPC policies determine real exposure.",
      severity: "info",
      confidence: "high",
      category: "baas",
      evidence: [{ label: "Signal", value: "Supabase URL/config pattern", location: truncate(location, 180) }],
      recommendation: "Keep service role keys server-side and verify RLS, Storage, and RPC policies."
    }));
  }

  for (const match of Array.from(text.matchAll(/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g)).slice(0, 20)) {
    const token = match[0];
    const payload = decodeJwtPayload(token);
    if (payload?.role === "service_role" || text.toLowerCase().includes("service_role")) {
      findings.push(finding({
        id: `baas.supabase_service_role:${location}:${maskSecret(token)}`,
        title: "Supabase service role key exposed",
        summary: "A Supabase service role token appears in client-visible evidence. This key can bypass RLS.",
        severity: "critical",
        confidence: "high",
        category: "baas",
        evidence: [{ label: "Token", value: maskSecret(token), location: truncate(location, 180) }],
        recommendation: "Rotate the service role key and move privileged Supabase operations to a backend."
      }));
    } else if (payload?.role === "anon" || String(payload?.iss ?? "").includes("supabase")) {
      findings.push(finding({
        id: `baas.supabase_public:${location}:${maskSecret(token)}`,
        title: "Supabase public key detected",
        summary: "A Supabase anon/public token appears in client-visible evidence. This is expected in many browser apps.",
        severity: "info",
        confidence: "high",
        category: "baas",
        evidence: [{ label: "Public token", value: maskSecret(token), location: truncate(location, 180) }],
        recommendation: "Verify RLS, Storage policies, and anonymous/authenticated behavior."
      }));
    }
  }

  if (/firebaseapp\.com|apiKey["']?\s*[:=]\s*["'][A-Za-z0-9_-]{20,}/i.test(text)) {
    findings.push(finding({
      id: `baas.firebase_config:${location}`,
      title: "Firebase public configuration detected",
      summary: "Firebase browser configuration appears in client-visible assets. This can be normal.",
      severity: "info",
      confidence: "high",
      category: "baas",
      evidence: [{ label: "Signal", value: "Firebase config pattern", location: truncate(location, 180) }],
      recommendation: "Verify Firestore, Realtime Database, and Storage security rules."
    }));
  }

  if (/\bpk_(?:live|test)_[A-Za-z0-9]{16,}\b/.test(text)) {
    findings.push(finding({
      id: `config.stripe_publishable:${location}`,
      title: "Stripe publishable key detected",
      summary: "A Stripe publishable key appears in client-visible assets. This is expected for Stripe.js.",
      severity: "info",
      confidence: "high",
      category: "secrets",
      evidence: [{ label: "Signal", value: "Stripe publishable key pattern", location: truncate(location, 180) }],
      recommendation: "Keep secret keys and price authority server-side."
    }));
  }

  if (/(auth0\.com|AUTH0_DOMAIN|VITE_AUTH0|NEXT_PUBLIC_AUTH0|cognito-idp|amazoncognito|COGNITO_(?:USER_POOL|CLIENT|REGION)|USER_POOL_ID|APPWRITE_ENDPOINT|VITE_APPWRITE|NEXT_PUBLIC_APPWRITE|NEXT_PUBLIC_SANITY|VITE_SANITY|SANITY_PROJECT_ID|SANITY_DATASET|CONTENTFUL_SPACE_ID|CONTENTFUL_DELIVERY_TOKEN|VITE_CONTENTFUL|NEXT_PUBLIC_CONTENTFUL|ctfassets\.net)/i.test(text)) {
    findings.push(finding({
      id: `config.auth_baas_public:${location}`,
      title: "Auth/BaaS public configuration detected",
      summary: "Auth or BaaS SDK configuration appears in client-visible assets.",
      severity: "info",
      confidence: "medium",
      category: "auth",
      evidence: [{ label: "Signal", value: "Auth0/Cognito/Appwrite/Sanity/Contentful style config", location: truncate(location, 180) }],
      recommendation: "Verify public client IDs are intentional and authorization is enforced server-side."
    }));
  }

  return findings;
}

function scanPublicEnv(text: string, location: string): Finding[] {
  const envPattern = new RegExp(`\\b(?:${publicEnvPrefixes.join("|")})[A-Z0-9_]{2,}\\b`, "g");
  return Array.from(new Set(Array.from(text.matchAll(envPattern)).map((match) => match[0]))).slice(0, 40).map((name) => {
    const suspicious = suspiciousEnvName.test(name);
    return finding({
      id: `framework.public_env:${location}:${name}`,
      title: suspicious ? "Suspicious public environment variable name detected" : "Public frontend environment variable detected",
      summary: suspicious
        ? "A public frontend env variable name contains words commonly associated with secrets."
        : "A frontend env variable name is present in browser-visible code. This is expected if the value is intentionally public.",
      severity: suspicious ? "medium" : "info",
      confidence: suspicious ? "medium" : "high",
      category: "framework",
      evidence: [{ label: "Variable", value: name, location: truncate(location, 180) }],
      recommendation: "Never place backend secrets in public frontend env variables."
    });
  });
}

function scanSourceDisclosure(context: ScanContext): Finding[] {
  return context.assets.filter((asset) => shouldAnalyzeLocation(context, asset.path)).flatMap((asset) => {
    const findings: Finding[] = [];
    if (asset.path.endsWith(".map") || /sourceMappingURL=.*\.map/.test(asset.content)) {
      findings.push(finding({
        id: `source.sourcemap:${asset.path}`,
        title: "Source map detected",
        summary: "Public source maps can expose source code, comments, routes, and internal names.",
        severity: "medium",
        confidence: "high",
        category: "source",
        evidence: [{ label: "Asset", value: truncate(asset.path, 180) }],
        recommendation: "Publish production source maps only intentionally and avoid embedding sensitive comments or source content."
      }));
    }
    return findings;
  });
}

function contextCorpus(context: ScanContext): string {
  return [
    context.target,
    ...context.assets.map((asset) => `${asset.path}\n${asset.content}`),
    ...context.requests.map((request) => `${request.url}\n${request.requestBody ?? ""}\n${request.responseBody ?? ""}`),
    ...context.storage.map((item) => `${item.key}\n${item.value}`),
    ...context.headers.map((entry) => `${entry.url}\n${Object.entries(entry.headers).map(([key, value]) => `${key}: ${value}`).join("\n")}`)
  ].join("\n");
}

function contextUrls(context: ScanContext): string[] {
  const htmlUrls = context.assets
    .filter((asset) => asset.kind === "html")
    .flatMap((asset) => Array.from(asset.content.matchAll(/\b(?:src|href|action)=["']([^"']+)["']/gi)).map((match) => {
      try {
        return new URL(match[1], asset.path).toString();
      } catch {
        return match[1];
      }
    }));
  return Array.from(new Set([
    context.target,
    ...context.assets.map((asset) => asset.path),
    ...context.requests.map((request) => request.url),
    ...context.headers.map((header) => header.url),
    ...htmlUrls
  ]));
}

function slugged(urls: string[], pattern: RegExp): string[] {
  return Array.from(new Set(urls.flatMap((url) => {
    const match = pattern.exec(url);
    pattern.lastIndex = 0;
    return match?.[1] ? [match[1]] : [];
  })));
}

function scanPlatforms(context: ScanContext): Finding[] {
  const findings: Finding[] = [];
  const text = contextCorpus(context);
  const urls = contextUrls(context);
  const externalScriptHosts = new Set(context.assets.filter((asset) => asset.kind === "script" && !shouldAnalyzeLocation(context, asset.path)).map((asset) => {
    try {
      return new URL(asset.path).hostname;
    } catch {
      return "";
    }
  }).filter(Boolean));

  if (/<meta[^>]+name=["']generator["'][^>]+content=["'][^"']*wordpress/i.test(text) || /\/wp-content\/|\/wp-includes\/|\/wp-json\/|wpApiSettings|admin-ajax\.php|wp-login\.php|api\.w\.org/i.test(text)) {
    const plugins = slugged(urls, /\/wp-content\/(?:mu-)?plugins\/([^/?#]+)/gi);
    const themes = slugged(urls, /\/wp-content\/themes\/([^/?#]+)/gi);
    findings.push(finding({
      id: "cms.wordpress.detected",
      title: "WordPress detected",
      summary: "WordPress browser-visible signals were observed. This is not a vulnerability; it helps tailor CMS-aware review.",
      severity: "info",
      confidence: "high",
      category: "cms",
      evidence: [{ label: "Signal", value: "WordPress assets, REST link, or runtime config" }],
      recommendation: "Review REST API exposure, plugin/theme inventory, nonces, admin-ajax actions, and WordPress hardening settings."
    }));
    if (/\bver=\d+(?:\.\d+){1,3}|content=["']WordPress\s+[^"']+/i.test(text)) {
      findings.push(finding({
        id: "cms.wordpress.version_exposed",
        title: "WordPress version may be exposed",
        summary: "A WordPress core or asset version hint appears in client-visible evidence.",
        severity: "low",
        confidence: "medium",
        category: "cms",
        evidence: [{ label: "Signal", value: "WordPress version hint" }],
        recommendation: "Keep WordPress core updated first. Reduce version disclosure only after patching and hardening are in place."
      }));
    }
    if (plugins.length > 0) {
      findings.push(finding({
        id: `cms.wordpress.plugin_inventory:${plugins.sort().join(",")}`,
        title: "WordPress plugin inventory visible",
        summary: "Loaded WordPress asset paths reveal plugin slugs. This is common, but useful for patch and exposure review.",
        severity: "info",
        confidence: "high",
        category: "cms",
        evidence: [{ label: "Plugins", value: truncate(plugins.join(", "), 180) }],
        recommendation: "Keep observed plugins updated, remove unused plugins, and verify sensitive plugin endpoints require nonce and capability checks."
      }));
    }
    if (themes.length > 0) {
      findings.push(finding({
        id: `cms.wordpress.theme_detected:${themes[0]}`,
        title: "WordPress theme detected",
        summary: "Loaded WordPress asset paths reveal the active theme slug.",
        severity: "info",
        confidence: "high",
        category: "cms",
        evidence: [{ label: "Theme", value: themes[0] }],
        recommendation: "Keep the theme updated and review custom theme code for exposed config or secret-like values."
      }));
    }
    if (/woocommerce|wc-ajax|wc_cart_fragments_params|wc_checkout_params|\/wp-json\/wc\/|\/wp-json\/wc\/store\//i.test(text)) {
      findings.push(finding({
        id: "cms.wordpress.woocommerce_detected",
        title: "WooCommerce detected",
        summary: "WooCommerce storefront, cart, checkout, or Store API signals are visible.",
        severity: "info",
        confidence: "high",
        category: "commerce",
        evidence: [{ label: "Signal", value: "WooCommerce asset, wc-ajax, checkout config, or Store API" }],
        recommendation: "Review checkout, cart, coupon, order, customer, and payment flows. Server-side logic should compute money and authority."
      }));
    }
  }

  const rules: Array<{ id: string; title: string; category: Finding["category"]; pattern: RegExp; recommendation: string }> = [
    { id: "platform.shopify.detected", title: "Shopify detected", category: "commerce", pattern: /window\.Shopify|Shopify\.theme|ShopifyAnalytics|cdn\.shopify\.com|\.myshopify\.com|\/cart(?:\/add)?\.js|shopify-section/i, recommendation: "Review cart, checkout, customer account, discount, and third-party app scripts. Keep Admin/private credentials server-side." },
    { id: "platform.webflow.detected", title: "Webflow detected", category: "platform", pattern: /webflow\.js|data-wf-page|data-wf-site|uploads-ssl\.webflow\.com|assets\.website-files\.com|window\.Webflow/i, recommendation: "Review custom code embeds, form workflows, analytics tags, and avoid embedding private API keys." },
    { id: "platform.drupal.detected", title: "Drupal detected", category: "cms", pattern: /drupalSettings|Drupal\.behaviors|\/sites\/default\/|\/core\/misc\/|\/jsonapi\/|content=["'][^"']*Drupal/i, recommendation: "Review anonymous JSON:API/REST access, module exposure, and keep sensitive config out of drupalSettings." },
    { id: "platform.joomla.detected", title: "Joomla detected", category: "cms", pattern: /content=["'][^"']*Joomla|\/media\/system\/|\/templates\/|\/administrator\//i, recommendation: "Keep Joomla core/extensions updated and protect admin access with strong authentication, MFA, and rate limiting." },
    { id: "platform.squarespace.detected", title: "Squarespace detected", category: "platform", pattern: /static\.squarespace\.com|squarespace-cdn\.com|Y\.Squarespace|sqs-block|sqs-layout/i, recommendation: "Review custom code injection, forms, commerce scripts, and third-party integrations." },
    { id: "platform.wix.detected", title: "Wix detected", category: "platform", pattern: /wixstatic\.com|wix-code|wixapps\.net|wixsite\.com|X-Wix-/i, recommendation: "Review custom code, connected apps, and form workflows to make sure private keys or customer data are not exposed in the browser." },
    { id: "platform.framer.detected", title: "Framer detected", category: "platform", pattern: /framerusercontent\.com|framer\.com\/m\/|data-framer-name|framer-motion/i, recommendation: "Review custom code embeds, analytics scripts, and production security headers." },
    { id: "platform.bubble.detected", title: "Bubble app detected", category: "platform", pattern: /bubble\.io|bubbleapps\.io|cdn\.bubble\.io|app\.bubble\.io|\/api\/1\.1\/wf\//i, recommendation: "Review Bubble privacy rules, API workflows, and client-visible data fields." },
    { id: "platform.ghost.detected", title: "Ghost detected", category: "cms", pattern: /ghost\/api\/content|ghost-content-api|\/ghost\/|ghost\.org/i, recommendation: "Content API keys can be public for public content, but Admin API keys must remain server-side." },
    { id: "platform.magento.detected", title: "Magento / Adobe Commerce detected", category: "commerce", pattern: /Magento_|\/static\/frontend\/|\/pub\/static\/|requirejs-config\.js|customer-data|\/rest\/V1\/|checkoutConfig/i, recommendation: "Review checkout config, customer-data endpoints, GraphQL/REST exposure, and payment/cart authority." },
    { id: "platform.prestashop.detected", title: "PrestaShop detected", category: "commerce", pattern: /\b(?:window\.)?prestashop\s*[.=]|prestashop\.urls|prestashop_static_token|\/modules\/[^"'\s<>]*prestashop|\/themes\/[^"'\s<>]*prestashop/i, recommendation: "Review module/theme inventory and cart/order/customer flows. A visible static_token can be expected and is not a backend secret by itself." },
    { id: "platform.opencart.detected", title: "OpenCart detected", category: "commerce", pattern: /index\.php\?route=|\/catalog\/view\/theme\/|\/catalog\/view\/javascript\/|common\/cart|checkout\/checkout/i, recommendation: "Review route/action exposure, cart and checkout fields, and admin authentication hardening." }
  ];

  for (const rule of rules) {
    if (rule.pattern.test(text)) {
      findings.push(finding({
        id: rule.id,
        title: rule.title,
        summary: `${rule.title} from browser-visible evidence. Platform detection is context, not proof of a vulnerability.`,
        severity: "info",
        confidence: "medium",
        category: rule.category,
        evidence: [{ label: "Signal", value: rule.title.replace(" detected", "") }],
        recommendation: rule.recommendation
      }));
    }
  }

  if (/\.replit\.app|\.repl\.co|replit\.dev|replit/i.test(context.target) || /\.replit\.app|\.repl\.co|replit\.dev/i.test(text)) {
    findings.push(finding({
      id: "platform.replit.detected",
      title: "Replit-hosted app detected",
      summary: "The target appears to be hosted on Replit or a Replit-style preview domain. This can be fine for demos, but production apps should verify hardening.",
      severity: "info",
      confidence: "high",
      category: "platform",
      evidence: [{ label: "Target", value: truncate(context.target, 180) }],
      recommendation: "Confirm whether this is demo, staging, or production. Keep secrets server-side, disable debug routes, use production headers, and avoid public dev builds."
    }));
  }

  for (const request of context.requests) {
    if (!shouldAnalyzeLocation(context, request.url)) continue;
    let path = "";
    try {
      path = new URL(request.url).pathname;
    } catch {
      continue;
    }
    if (/^\/(?:api\/)?(?:debug|test|dev|env|config|status|health)$|\/__repl\b|\/vite\b/i.test(path)) {
      findings.push(finding({
        id: `platform.replit.public_dev_route:${path}`,
        title: "Development-style route observed",
        summary: "A debug, config, health, test, or dev-style route was observed in browser traffic.",
        severity: /env|config|debug/i.test(path) ? "medium" : "low",
        confidence: "medium",
        category: "platform",
        evidence: [{ label: "Route", value: path, location: truncate(request.url, 180) }],
        recommendation: "Remove public debug routes or require authentication. Health endpoints should return only minimal status."
      }));
    }
  }

  if (/drupalSettings/i.test(text) && sensitiveKey.test(text)) {
    findings.push(finding({
      id: "platform.drupal.drupal_settings_public",
      title: "Drupal settings contain sensitive-looking keys",
      summary: "drupalSettings is public to the browser. Sensitive-looking field names were observed near Drupal evidence.",
      severity: "medium",
      confidence: "medium",
      category: "cms",
      evidence: [{ label: "Signal", value: "drupalSettings with sensitive-looking key names" }],
      recommendation: "Treat drupalSettings as public and keep secrets, private IDs, and privileged configuration server-side."
    }));
  }

  if (/shpat_|shopify_admin|admin_api/i.test(text)) {
    findings.push(finding({
      id: "platform.shopify.storefront_token",
      title: "Shopify private/admin credential pattern observed",
      summary: "A Shopify Admin/private-app token or credential-like pattern appears in client-visible evidence.",
      severity: "critical",
      confidence: "high",
      category: "commerce",
      evidence: [{ label: "Signal", value: "Shopify admin/private token pattern" }],
      recommendation: "Admin and private app credentials must never ship to the browser. Rotate confirmed exposed credentials."
    }));
  }

  if (externalScriptHosts.size >= 8) {
    findings.push(finding({
      id: `platform.third_party_script_surface:${externalScriptHosts.size}`,
      title: "Third-party script surface is broad",
      summary: "The scan observed many third-party script hosts. This expands the browser trust surface, especially on login, account, and checkout pages.",
      severity: /checkout|cart|account|login|payment/i.test(context.target) ? "medium" : "low",
      confidence: "medium",
      category: "platform",
      evidence: [{ label: "External script hosts", value: `${externalScriptHosts.size}` }],
      recommendation: "Remove unused scripts/apps/plugins, review scripts on sensitive pages, and add a restrictive CSP where possible."
    }));
  }

  const visibleText = context.assets.filter((asset) => asset.kind === "html").map((asset) => asset.content).join("\n").toLowerCase();
  if (/admin|internal|backoffice|ops|support|staff/i.test(visibleText) && /dashboard|panel|console|admin/i.test(visibleText)) {
    findings.push(finding({
      id: "platform.internal_tool.detected",
      title: "Internal-tool surface detected",
      summary: "The page contains admin, internal, support, staff, or backoffice-style labels. Public internal tools should be carefully protected.",
      severity: /login|sign in|sso|password/i.test(visibleText) ? "info" : "medium",
      confidence: "medium",
      category: "platform",
      evidence: [{ label: "Signal", value: "Internal/admin UI language" }],
      recommendation: "Ensure internal tools require SSO/MFA, restrict network access where appropriate, and avoid exposing admin metadata to unauthenticated visitors."
    }));
  }

  return findings;
}

function looksSensitiveValue(value: unknown): boolean {
  if (typeof value !== "string") return typeof value === "number" || typeof value === "boolean";
  const trimmed = value.trim();
  if (!trimmed || trimmed === "********" || /^[*•]+$/.test(trimmed) || trimmed.includes("...")) return false;
  if (/^(true|false|null|undefined)$/i.test(trimmed)) return false;
  return trimmed.length >= 8 || /:\/\/|eyJ|sk_|pk_|SG\.|xox|AKIA|ASIA|AIza/i.test(trimmed);
}

function parseJson(value?: string): unknown {
  if (!value) return null;
  try { return JSON.parse(value); } catch { return null; }
}

function findSensitiveJsonFields(value: unknown, path = "$"): Array<{ path: string; value: unknown; actual: boolean }> {
  const matches: Array<{ path: string; value: unknown; actual: boolean }> = [];
  if (!value || typeof value !== "object") return matches;
  if (Array.isArray(value)) {
    value.slice(0, 50).forEach((item, index) => matches.push(...findSensitiveJsonFields(item, `${path}[${index}]`)));
    return matches;
  }
  for (const [key, fieldValue] of Object.entries(value as Record<string, unknown>)) {
    const nextPath = `${path}.${key}`;
    if (sensitiveKey.test(key)) matches.push({ path: nextPath, value: fieldValue, actual: looksSensitiveValue(fieldValue) });
    matches.push(...findSensitiveJsonFields(fieldValue, nextPath));
  }
  return matches;
}

function scanNetwork(context: ScanContext): Finding[] {
  const findings: Finding[] = [];
  for (const request of context.requests) {
    if (!shouldAnalyzeLocation(context, request.url)) continue;

    let parsed: URL;
    try { parsed = new URL(request.url); } catch { continue; }

    for (const [key, value] of parsed.searchParams.entries()) {
      if (/(token|secret|key|jwt|session|password)/i.test(key)) {
        const controlFlag = /^(true|false|1|0|yes|no)$/i.test(value) || value.length < 8;
        findings.push(finding({
          id: `network.query_secret:${request.url}:${key}`,
          title: controlFlag ? "Secret-related query flag observed" : "Sensitive value appears in URL",
          summary: controlFlag
            ? "The query parameter references secret/key concepts, but the value looks like a boolean/control flag."
            : "A URL query parameter looks like it may contain a token or secret.",
          severity: controlFlag ? "info" : "high",
          confidence: controlFlag ? "medium" : "high",
          category: "network",
          evidence: [{ label: "Query parameter", value: `${key}=${maskSecret(value)}`, location: truncate(request.url, 180) }],
          recommendation: controlFlag ? "Avoid putting actual secret values in query strings." : "Move tokens out of URLs and use secure cookies or authorization headers."
        }));
      }
    }

    for (const field of clientControlledFields) {
      const fieldPattern = new RegExp(`["']?${field}["']?\\s*[:=]`, "i");
      if (parsed.searchParams.has(field) || fieldPattern.test(request.requestBody ?? "")) {
        findings.push(finding({
          id: `network.client_controlled:${request.url}:${field}`,
          title: "Server-side verification field observed",
          summary: "A browser request includes a field that can affect commerce, ownership, or authorization if a backend trusts it directly. Frontguard cannot tell whether the backend is already validating it correctly.",
          severity: "info",
          confidence: "medium",
          category: "network",
          evidence: [{ label: "Field", value: field, location: truncate(request.url, 180) }],
          recommendation: "Treat this as a review note: confirm the server validates or recalculates this value from trusted server-side state before making money, ownership, tenant, role, or order decisions."
        }));
      }
    }

    if (/\/graphql\b/i.test(parsed.pathname) || /(?:query|mutation)\s+[A-Za-z0-9_]+/.test(request.requestBody ?? "")) {
      findings.push(finding({
        id: `network.graphql:${request.url}`,
        title: "GraphQL endpoint observed",
        summary: "GraphQL traffic was observed. Review resolver authorization, introspection, and over-fetching.",
        severity: "info",
        confidence: "medium",
        category: "network",
        evidence: [{ label: "Endpoint", value: truncate(request.url, 180) }],
        recommendation: "Verify resolver-level authorization and avoid returning sensitive fields broadly."
      }));
    }

    if (/__schema|__type|IntrospectionQuery/.test(`${request.requestBody ?? ""}\n${request.responseBody ?? ""}`)) {
      findings.push(finding({
        id: `network.graphql_introspection:${request.url}`,
        title: "GraphQL introspection observed",
        summary: "GraphQL introspection data or an introspection query was observed.",
        severity: "medium",
        confidence: "high",
        category: "network",
        evidence: [{ label: "Endpoint", value: truncate(request.url, 180) }],
        recommendation: "Restrict introspection in production unless intentionally public."
      }));
    }

    const fields = findSensitiveJsonFields(parseJson(request.responseBody)).slice(0, 20);
    for (const field of fields) {
      findings.push(finding({
        id: `network.sensitive_response:${request.url}:${field.path}`,
        title: field.actual ? "Sensitive value appears in a network response" : "Sensitive field name appears in a network response",
        summary: field.actual
          ? "A response contains a sensitive-looking field with a non-empty value."
          : "A response contains a sensitive-looking field name, but the value appears empty, masked, boolean-like, or schema-like.",
        severity: field.actual ? "high" : "low",
        confidence: "medium",
        category: "network",
        evidence: [
          { label: "JSON path", value: field.path, location: truncate(request.url, 180) },
          { label: "Value preview", value: maskSecret(String(field.value ?? "")) }
        ],
        recommendation: "Return only fields the current user needs and enforce authorization server-side."
      }));
    }

    findings.push(...scanSecrets(`${request.requestBody ?? ""}\n${request.responseBody ?? ""}`, request.url));
  }
  return findings;
}

function scanHeaders(context: ScanContext): Finding[] {
  const findings: Finding[] = [];
  for (const entry of context.headers) {
    if (!shouldAnalyzeLocation(context, entry.url)) continue;

    const headers = Object.fromEntries(Object.entries(entry.headers).map(([key, value]) => [key.toLowerCase(), value]));
    if (!headers["content-security-policy"]) {
      findings.push(finding({
        id: `headers.missing_csp:${entry.url}`,
        title: "Content Security Policy is missing",
        summary: "No Content-Security-Policy header was observed for this response.",
        severity: "medium",
        confidence: "high",
        category: "headers",
        evidence: [{ label: "Header", value: "content-security-policy not found", location: truncate(entry.url, 180) }],
        recommendation: "Add a production CSP that limits script, connect, frame, and object sources."
      }));
    } else if (/unsafe-inline|unsafe-eval|\*/i.test(headers["content-security-policy"])) {
      findings.push(finding({
        id: `headers.weak_csp:${entry.url}`,
        title: "Content Security Policy allows risky sources",
        summary: "The CSP contains broad or risky directives.",
        severity: "medium",
        confidence: "high",
        category: "headers",
        evidence: [{ label: "CSP", value: truncate(headers["content-security-policy"], 180), location: truncate(entry.url, 180) }],
        recommendation: "Tighten CSP and avoid unsafe-inline/unsafe-eval where possible."
      }));
    }
    if (entry.url.startsWith("https://") && !headers["strict-transport-security"]) {
      findings.push(finding({
        id: `headers.missing_hsts:${entry.url}`,
        title: "Strict-Transport-Security is missing",
        summary: "No HSTS header was observed for this HTTPS response.",
        severity: "low",
        confidence: "high",
        category: "headers",
        evidence: [{ label: "Header", value: "strict-transport-security not found", location: truncate(entry.url, 180) }],
        recommendation: "Add HSTS after confirming HTTPS is stable across the domain."
      }));
    }
    if (!headers["x-content-type-options"]) {
      findings.push(finding({
        id: `headers.missing_nosniff:${entry.url}`,
        title: "X-Content-Type-Options is missing",
        summary: "No X-Content-Type-Options header was observed.",
        severity: "low",
        confidence: "high",
        category: "headers",
        evidence: [{ label: "Header", value: "x-content-type-options not found", location: truncate(entry.url, 180) }],
        recommendation: "Set X-Content-Type-Options: nosniff."
      }));
    }
    const cors = headers["access-control-allow-origin"];
    if (cors === "*" || (headers["access-control-allow-credentials"] === "true" && cors)) {
      findings.push(finding({
        id: `headers.cors:${entry.url}`,
        title: "Permissive CORS policy observed",
        summary: "A response includes broad or credentialed cross-origin policy.",
        severity: headers["access-control-allow-credentials"] === "true" ? "high" : "medium",
        confidence: "medium",
        category: "headers",
        evidence: [{ label: "Access-Control-Allow-Origin", value: cors, location: truncate(entry.url, 180) }],
        recommendation: "Restrict allowed origins for authenticated APIs."
      }));
    }
  }
  return findings;
}

function scanStorage(context: ScanContext): Finding[] {
  const findings: Finding[] = [];
  for (const item of context.storage) {
    if (sensitiveStorageKey.test(item.key)) {
      const normalizedKey = item.key.toLowerCase();
      const pubflowSession = normalizedKey === "pubflow_session_id";
      findings.push(finding({
        id: `storage.sensitive:${item.scope}:${item.key}`,
        title: pubflowSession ? "Pubflow session identifier stored in browser storage" : "Sensitive session value stored in browser storage",
        summary: pubflowSession
          ? "A Pubflow session identifier was found in browser storage. This is low-risk unless it authenticates requests by itself."
          : "A token or session-like value is stored in browser-accessible storage.",
        severity: pubflowSession ? "info" : item.scope === "localStorage" ? "medium" : "low",
        confidence: pubflowSession ? "medium" : "high",
        category: "storage",
        evidence: [{ label: `${item.scope} key`, value: `${item.key}=${maskSecret(item.value)}` }],
        recommendation: pubflowSession
          ? "Keep this as a non-authoritative identifier only. Prefer HttpOnly cookies for real auth/session authority."
          : "Prefer HttpOnly cookies for highly sensitive session material when the architecture allows it, and clear storage on logout."
      }));
    }

    if (item.scope === "indexedDB" || item.scope === "cache") {
      findings.push(finding({
        id: `storage.persistent:${item.scope}:${item.key}`,
        title: `${item.scope === "indexedDB" ? "IndexedDB" : "Cache Storage"} entry detected`,
        summary: "Persistent browser storage is present and may retain API responses or session-adjacent data.",
        severity: "info",
        confidence: "medium",
        category: "storage",
        evidence: [{ label: item.scope, value: item.key }],
        recommendation: "Verify private data is not cached longer than intended and is cleared on logout when needed."
      }));
    }
  }
  return findings;
}

function scanFrameworkSignals(context: ScanContext): Finding[] {
  const joined = context.assets.filter((asset) => shouldAnalyzeLocation(context, asset.path)).map((asset) => asset.content).join("\n");
  const signals: Array<[string, RegExp]> = [
    ["Vite", /\/assets\/|import\.meta\.env|VITE_/],
    ["Next.js", /_next\/static|__NEXT_DATA__|NEXT_PUBLIC_/],
    ["SvelteKit", /_app\/immutable|PUBLIC_/],
    ["Nuxt", /_nuxt\/|__NUXT__|NUXT_PUBLIC_/],
    ["Astro", /_astro\//],
    ["React", /react|REACT_APP_/i],
    ["Angular", /ng-version|polyfills/]
  ];
  return signals.filter(([, pattern]) => pattern.test(joined)).map(([name]) => finding({
    id: `framework.${name.toLowerCase()}`,
    title: `${name} detected`,
    summary: "Framework signal detected. Frontguard uses this to contextualize public env variables and build artifacts.",
    severity: "info",
    confidence: "medium",
    category: "framework",
    evidence: [{ label: "Framework", value: name }],
    recommendation: "No action required."
  }));
}

function dedupe(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  return findings.filter((finding) => {
    if (seen.has(finding.id)) return false;
    seen.add(finding.id);
    return true;
  });
}

export function analyze(context: ScanContext): Finding[] {
  const ownedAssets = context.assets.filter((asset) => shouldAnalyzeLocation(context, asset.path));
  return dedupe([
    ...ownedAssets.flatMap((asset) => scanSecrets(asset.content, asset.path)),
    ...ownedAssets.flatMap((asset) => scanPublicConfig(asset.content, asset.path)),
    ...ownedAssets.flatMap((asset) => scanPublicEnv(asset.content, asset.path)),
    ...scanSourceDisclosure(context),
    ...scanPlatforms(context),
    ...scanNetwork(context),
    ...scanHeaders(context),
    ...scanStorage(context),
    ...scanFrameworkSignals(context)
  ]);
}

export function severityWeight(severity: Severity): number {
  return { critical: 5, high: 4, medium: 3, low: 2, info: 1 }[severity];
}

export function countBySeverity(findings: Finding[]): Record<Severity, number> {
  return findings.reduce<Record<Severity, number>>((counts, finding) => {
    counts[finding.severity] += 1;
    return counts;
  }, { critical: 0, high: 0, medium: 0, low: 0, info: 0 });
}
