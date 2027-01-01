/*
©AngelaMos | 2026
stripe.go

Recipe for bait Stripe keys

The secret key, the publishable key and the webhook secret begin like real ones
(sk_live_, pk_live_ and whsec_). The rest is random.

Connects to:
  recipes.go - registers the recipe and makes the random text
*/

package recipes

const (
	stripeSecretPrefix      = "sk_live_"
	stripePublishablePrefix = "pk_live_"
	stripeWebhookPrefix     = "whsec_"

	stripeKeyBodyLen     = 24
	stripeWebhookBodyLen = 32
)

type Stripe struct{}

func (Stripe) Name() string { return keyStripe }

func (Stripe) Generate() []EnvLine {
	return []EnvLine{
		{Comment: "Stripe production keys"},
		{
			Key:   "STRIPE_SECRET_KEY",
			Value: stripeSecretPrefix + RandomAlnumMixed(stripeKeyBodyLen),
		},
		{
			Key:   "STRIPE_PUBLISHABLE_KEY",
			Value: stripePublishablePrefix + RandomAlnumMixed(stripeKeyBodyLen),
		},
		{
			Key:   "STRIPE_WEBHOOK_SECRET",
			Value: stripeWebhookPrefix + RandomAlnumMixed(stripeWebhookBodyLen),
		},
	}
}
