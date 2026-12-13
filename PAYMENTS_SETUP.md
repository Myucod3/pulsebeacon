# Free ($0 Upfront) Payment Setup for PulseBeacon

PulseBeacon natively supports **LemonSqueezy** (recommended worldwide, handles global sales tax/VAT as Merchant of Record) and **Stripe Payment Links** — both cost **$0/month** and only charge a small fee when a customer actually pays you.

---

## Option A (Recommended): LemonSqueezy ($0/mo, Global Payouts)

1. Sign up free at `https://lemonsqueezy.com` and create a store (`PulseBeacon`).
2. Create **2 subscription products**:
   - **PulseBeacon Pro** — `$9 / month` (copy its **Checkout URL**)
   - **PulseBeacon Team** — `$29 / month` (copy its **Checkout URL**)
3. In LemonSqueezy go to **Settings → Webhooks → + Add Webhook**:
   - **Callback URL:** `https://pulsebeacon.onrender.com/api/webhooks/lemonsqueezy`
   - **Signing Secret:** create any strong random string (save it!)
   - **Events to check:** `order_created`, `subscription_created`, `subscription_updated`, `subscription_resumed`, `subscription_cancelled`, `subscription_expired`
4. In **Render Dashboard → pulsebeacon → Environment**, add these 3 variables:
   - `LEMONSQUEEZY_CHECKOUT_PRO_URL` = your Pro checkout URL
   - `LEMONSQUEEZY_CHECKOUT_TEAM_URL` = your Team checkout URL
   - `LEMONSQUEEZY_WEBHOOK_SECRET` = your webhook signing secret
5. Save — Render restarts automatically and every user clicking **Upgrade** is sent straight to checkout with their email & `user_id` prefilled, and their account unlocks Pro/Team **automatically** the second payment clears!

---

## Option B: Stripe Payment Links ($0/mo)

1. Sign up free at `https://dashboard.stripe.com`.
2. Go to **Products → Payment Links** and create 2 recurring monthly links:
   - **PulseBeacon Pro ($9/mo)** → copy the `https://buy.stripe.com/...` URL
   - **PulseBeacon Team ($29/mo)** → copy the `https://buy.stripe.com/...` URL
3. Go to **Developers → Webhooks → Add endpoint**:
   - **Endpoint URL:** `https://pulsebeacon.onrender.com/api/webhooks/stripe`
   - **Events:** `checkout.session.completed`, `customer.subscription.created`, `customer.subscription.updated`, `customer.subscription.deleted`
   - Copy the **Signing secret** (`whsec_...`).
4. In **Render Dashboard → pulsebeacon → Environment**, add:
   - `STRIPE_CHECKOUT_PRO_URL` = your Pro payment link
   - `STRIPE_CHECKOUT_TEAM_URL` = your Team payment link
   - `STRIPE_WEBHOOK_SECRET` = `whsec_...`
5. Save — Stripe checkout + automatic upgrades & cancellations are live!
