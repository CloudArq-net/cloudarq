// The engine's answer, as a caller reads it. These types are the JSON
// internal/report writes, named the way it names it: a field renamed here
// and not there is a caller that reads undefined, which no type checker
// would report on its own.
//
// Every answer carries a version. These types describe version 1, and a
// caller that meets another should refuse it rather than guess at a field
// that moved.

/** A run of the sentence: its text, what the engine knows about it, and the
 *  note it refers to. `mark` is exact, beyond, unknown or code. */
export interface Span {
	text: string;
	mark?: string;
	note?: number;
}

/** Where in the document a fact was written: the line, and the operator or
 *  member that wrote it. */
export interface Written {
	line: number;
	operator?: string;
	member?: string;
}

/** A caveat or an anomaly, numbered so the sentence and the term table can
 *  point at it. */
export interface Note {
	number: number;
	kind: string;
	anomaly?: string;
	claim?: string;
	construct?: string;
	message: string;
	source: string;
}

/** One claim's constraint, in the form a renderer draws and a witness is
 *  built from. */
export interface Constraint {
	kind: string;
	value?: string;
	reason?: string;
	members?: Constraint[];
}

/** One claim of a term: what it admits, in the lattice's words and as the
 *  document writes it. */
export interface Claim {
	claim: string;
	constraint: Constraint;
	rendered: string;
	words: string;
	mark?: string;
	note?: number;
	written: Written[];
}

/** One statement of the document, located in the bytes it was pasted as. */
export interface Statement {
	index: number;
	sid: string;
	offset: number;
	length: number;
	firstLine: number;
	lastLine: number;
	sha256: string;
}

/** The document the engine read, and what it found wrong with it before any
 *  grant. */
export interface DocumentReport {
	bytes: number;
	lines: number;
	sha256: string;
	version: string;
	statements: Statement[];
	anomalies: Note[];
}

/** One sentence of the answer: its text, and its spans. */
export interface Sentence {
	sentence: string;
	spans: Span[];
}

/** A question a reader may be asked: the declaration that answers yes, as
 *  an owner's declaration carries it, and the question in words. */
export interface Question {
	declaration: string;
	sentence: string;
	spans: Span[];
}

/** One string under Principal: its text as written, the member it sits
 *  under, as "Principal.AWS", or "Principal" for a Principal that is "*"
 *  itself, and its line. `start` and `end` are the byte offsets of its
 *  literal, [start, end), given only where an edit names the one place it
 *  removes. */
export interface Leaf {
	text: string;
	member: string;
	line: number;
	start?: number;
	end?: number;
}

/** The edit a proven fix makes, where it is written, and the digest of the
 *  policy it leaves, never that policy's text. `removes` is principal,
 *  member, statement or policy, the last when the policy is replaced by one
 *  that lets no one in. */
export interface Edit {
	removes: string;
	statement: number;
	sid: string;
	firstLine: number;
	lastLine: number;
	leaf: Leaf;
	grantNumbers: number[];
	sha256: string;
}

/** How the policy could shut one population out, and whether the engine
 *  proved it. `status` is proven, unproven or words; `check` says what
 *  refused an unproven fix: leaf, effect, bound, span, parse, owner, grants,
 *  placements, condition, principal or managed. */
export interface Fix {
	status: string;
	check?: string;
	sentence: string;
	spans: Span[];
	edit?: Edit;
	shutsOut?: Sentence;
	after?: Sentence;
}

/** Who one population is and how the policy lets it in, each place the
 *  statement writes its principal, what its owners may be asked, and its
 *  fix. */
export interface Way {
	principal: Leaf[];
	who: Sentence;
	how: Sentence;
	questions?: Question[];
	fix?: Fix;
}

/** One owner a population is pinned to. `scope` is owner, repository,
 *  enterprise, account, organisation, tenant or provider; `kind` is name or
 *  id. `listed` is written for an AWS account a vendor publishes as its
 *  own, where the grant names it by an ARN in the partition the vendor
 *  publishes it in, declared or not; it names the owner and moves no ring.
 *  `notYours` is written where the reader answered that the owner is not
 *  theirs, which leaves it theirs by nothing else: pinned so, it is a named
 *  outsider, a SAML provider's sign-ins too, not known, since the answer
 *  says whose the provider is and not whom it signs in. */
export interface Owner {
	label: string;
	declaration?: string;
	scope: string;
	kind: string;
	value: string;
	name?: string;
	declared: boolean;
	recognised?: boolean;
	recyclable: boolean;
	notYours?: boolean;
	listed?: Listed;
}

/** The vendor that publishes an AWS account as its own, and each page it
 *  does so on, in the order of the engine's list. */
export interface Listed {
	vendor: string;
	uses: ListedUse[];
}

/** One page that publishes an account: what the vendor uses the account
 *  for, the page's address, and the date it was read, as YYYY-MM-DD. */
export interface ListedUse {
	use: string;
	source: string;
	checked: string;
}

/** One of whom a finding's way in lets in. `kind` is platform, everyone
 *  with an account on the platform the grant's issuer is on, whose `value`
 *  is null; aws-account, one AWS account, whose `value` is its id;
 *  github-owner, whoever runs a workflow in any repository of one GitHub
 *  owner, whose `value` is the owner as the subject writes it, with its id
 *  after an @ where it writes one; or github-repository, whoever runs one
 *  in one repository, whose `value` is owner/repository as the subject
 *  writes it. */
export interface Caller {
	kind: string;
	value: string | null;
}

/** Facts about a finding's way in, each written on every finding, so that
 *  one the engine did not read says so. `noSecret` is yes or no;
 *  `ownerLeftOpen` holds the starts of an owner's name the subject writes
 *  and leaves to a wildcard, as the policy writes them, in byte order, each
 *  once and none beginning with another, and is empty where it writes
 *  none; `externalId` is required, absent, not-applicable or not-known;
 *  `management` is yes, no or not-known; `refs` is any-branch,
 *  branch-pattern or not-known for a github/ rule's finding, and not-read
 *  for every other; `used` is no, not-known or not-read: no where a scan's
 *  bundle says the role went unused in the 90 days that end four hours
 *  before its read, in every Region its account has enabled now, all of which
 *  AWS tracks; not-known where it was used, or where no use recorded cannot
 *  say so; not-read where its use was not read, and for a policy read
 *  alone; `reach` is not-read; `registrableName` and `danglingIssuer` are
 *  not-checked. */
export interface Inputs {
	noSecret: string;
	ownerLeftOpen: string[];
	externalId: string;
	refs: string;
	management: string;
	registrableName: string;
	danglingIssuer: string;
	reach: string;
	used: string;
}

/** What the engine finds of one way in when it meets a rule. `rule` is
 *  web-identity/no-owner, web-identity/owner-left-open,
 *  aws-account/no-external-id, aws-account/any-account,
 *  github/any-repository, github/any-branch or github/branch-pattern. `id` and
 *  `pairingKey` are given to the findings of a role a scan's bundle lists,
 *  and to no finding of a policy read alone, which names no role.
 *  `callers` are who the way in lets in that the rule is about, never
 *  empty. `through` is the identity provider's ARN or the service the
 *  principal names, and null for an AWS principal. `condition` is each
 *  claim the way in's term holds, written claim=rendering, and after them,
 *  where Denies of the policy change whom the way in names, what each Deny
 *  leaves of its callers, written "deny unless claim=rendering", " or "
 *  between two claims it spares by, "claim=sha256:" with the digest of the
 *  rendering where it lists several Organizations beside a way in held to
 *  an account, or the like, and one "deny unless sha256:" with the digest
 *  of them all where they take more than 512 bytes; empty where there is
 *  neither. `unread` are the conditions its statement writes that the grant
 *  does not read, written "operator key values", empty where it reads every
 *  one. Either is null where it is not known, never where there are none. */
export interface Finding {
	rule: string;
	id?: string;
	pairingKey?: string;
	callers: Caller[];
	through: string | null;
	condition: string[] | null;
	unread: string[] | null;
	inputs: Inputs;
}

/** Where one term of a grant lands on its own, what decided the place, the
 *  owners that pin it, its way in, and what the engine finds of it.
 *  `place` is anyone, platform, outsider, yours, people, saml or service;
 *  `state` is exact or unknown. A population with no finding is not one the
 *  engine found clean: its state and basis say how far it was read.
 *  `ground` is what binds a service to the role's own account, apart from
 *  the basis, by one rule for every service: trust-condition where the
 *  trust binds it to the account read by a condition of its own, the
 *  statement's on aws:SourceAccount or aws:SourceArn, or a Deny's sparing
 *  that account alone; otherwise pass-rule where a row records that the
 *  role is passed to the service (Lambda, EC2, ECS tasks), IAM's rule that
 *  a role can be passed only to a service of its own account, whatever the
 *  statement writes; otherwise service-linked where the role is the
 *  service-linked role AWS made for a service whose own pages say it acts
 *  through it for the account's resources and which AWS Organizations
 *  gives no trusted access (ECS, RDS, Support and others). It is absent
 *  where none holds, and on every population that is not one service's. */
export interface Population {
	term: number;
	place: string;
	state: string;
	basis: string;
	ground?: string;
	owners: Owner[];
	way?: Way;
	finding?: Finding;
}

/** One grant: who a statement admits, and everything the answer says about
 *  it beyond the sentence. */
export interface Grant {
	number: number;
	statement: number;
	sid: string;
	issuer: string;
	issuerWritten?: Written;
	effect: string;
	exact: boolean;
	beyond: boolean;
	empty: boolean;
	top: boolean;
	admits: string;
	terms: Claim[][];
	notes: Note[];
	/** The conditions the grant's statement writes that the grant does not
	 *  read, as a finding of the grant writes them: empty where it reads
	 *  every one, and null where it is not known, never where there are
	 *  none. */
	unread: string[] | null;
	sentence: string;
	spans: Span[];
	caption: string;
	witness?: string;
	witnessHeading?: string;
	witnessCaption?: string;
	/** Where the grant lands: anyone, platform, outsider, yours, people,
	 *  saml, service, refused or nobody; `placementState` is exact or
	 *  unknown, and absent beside refused and nobody. */
	placement?: string[];
	placementState?: string;
	populations?: Population[];
}

/** What `admits` answers. `error` carries the engine's refusal; `stopped` is
 *  a mark a caller may set for an engine that trapped, and the engine never
 *  writes it. */
export interface Answer {
	v: number;
	error?: string;
	stopped?: boolean;
	/** What was taken off the bytes given to reach the trust policy
	 * answered: the output of aws iam get-role or list-roles around it, or
	 * its URL encoding. Absent when the bytes given were the policy. */
	unwrapped?: string;
	document?: DocumentReport;
	grants: Grant[];
	/** Why the organisation's resource control policies cannot narrow who
	 *  assumes the role, as a scan's bundle records it, so that the bounds
	 *  do not name them: service-linked-role, management-account or
	 *  not-a-member. Absent where the bundle records none of these or does
	 *  not say, from the answer to a policy read alone, and from one that
	 *  read no statement. */
	rcpsDoNotApply?: string;
	/** The partition of AWS the role is in, where a scan read it in another than `aws`: some of what the engine read of AWS's services was read for `aws` alone. */
	partition?: string;
	/** What the answer remarks of the recyclable owners of a platform the
	 *  rings' populations are pinned to: one sentence for each owner, once,
	 *  in the order of the rows and then of their owners, as "github:acme:
	 *  its name may pass to another owner." for an owner named by a name,
	 *  and "Enterprise 123: nothing read says its id stays with one
	 *  owner." for one named by an id. An AWS account, a SAML provider and
	 *  a per-tenant issuer's tenant take none. Absent where there is
	 *  nothing to remark. */
	remarks?: string[];
	/** True on every answer `remark` gives, and absent from every read: the
	 *  answer kept was placed again for the owners declared now, and what
	 *  it quotes of the document, and the document's digests, are as the
	 *  last read wrote them. */
	placedAgain?: boolean;
}

/** The token as the engine read it. */
export interface TokenReport {
	error?: string;
	decoded: boolean;
	claims: number;
}

/** The claim the constraint kept the token out on. */
export interface Excluded {
	claim: string;
	constraint: string;
}

/** One claim of the token against one grant. `result` is satisfies, fails,
 *  not named or not evaluated. */
export interface ClaimOutcome {
	claim: string;
	value: string;
	constraint: Constraint;
	rendered: string;
	mark?: string;
	result: string;
	why?: string;
	note?: number;
	written: Written[];
}

/** One grant's answer for the token. */
export interface Outcome {
	number: number;
	statement: number;
	sid: string;
	issuer: string;
	effect: string;
	exact: boolean;
	admitted: boolean;
	witness: boolean;
	heading: Span[];
	sentence: string;
	spans: Span[];
	excludes: Excluded | null;
	named: string[];
	claims: ClaimOutcome[];
}

/** What `explain` answers. */
export interface Explanation {
	v: number;
	error?: string;
	stopped?: boolean;
	/** What was taken off the bytes given, as Answer's. */
	unwrapped?: string;
	token: TokenReport;
	heading: Span[];
	sentence: string;
	spans: Span[];
	grants: Outcome[];
}

/** The version of the answer schema these types describe. */
export const ANSWER_VERSION = 1;
