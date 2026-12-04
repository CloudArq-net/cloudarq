# 13 · Doors and credentials not kept, answered

**The bundle.** `testdata/azure-bundles/13-doors-not-kept/bundle.json`: the collector left out what
the engine would refuse a whole bundle for (applications and a subscription not named by GUIDs, an
identity of another subscription, a door listed twice, a credential that is not an object and one
naming another identity), said so in `limits`, and marked each list that lost something `partial`.

**What the answer adds.**
- The engine reads the bundle: nothing in it is refused, and the command exits 0 with every door
  answered.
- `deploy` and `deployer` each lost a credential, so their credentials are `partial`. Each answers
  the credential that was kept, places the ring of anyone as unknown, and quotes the collector's
  line naming the door: who else can sign in as it is not known.
- `billing` was listed twice and kept once. Its credentials were read whole and hold none, so nobody
  signs in as it through one.
- The findings say the applications, the subscriptions and `production`'s identities are `partial`,
  and every line of `limits` goes to standard error, so the doors left out are never taken for
  doors the tenant does not hold.
