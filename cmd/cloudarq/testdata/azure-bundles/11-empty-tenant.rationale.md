# 11 · A tenant with no doors listed, answered

**The bundle.** `testdata/azure-bundles/11-empty-tenant/bundle.json`: no application, read whole,
and no subscription in a list ARM answered, which holds only the subscriptions the sign-in may see.

**What the answer adds.** There is no door, so the text holds no answer, only the three lines said
after every tenant's doors: Graph's list of service principals was read whole and holds no vendor,
none of Microsoft's, and no other kind. The command exits 0. Standard error quotes the collector's
line that ARM lists only the subscriptions the sign-in has been granted access to, so no door is
claimed of the rest. The findings carry `doors` empty beside the applications' status `read` and the
subscriptions' status `partial` with that line in `limits`: this tenant is told from one whose
subscriptions were refused (case 08) by the status and the line, never by an empty list, and never
read as a tenant known to hold no managed identity.
