// Command cloudarq-collect reads one cloud account, tenant or project and
// writes the bundle the engine reads: `cloudarq-collect aws --profile prod
// > estate.json`, `cloudarq-collect azure > tenant.json`, or
// `cloudarq-collect gcp --project acme-prod > project.json`.
//
// It runs with the customer's own credentials, from AWS's standard chain -
// a profile, SSO, the environment - or from the Azure CLI's or the Google
// Cloud CLI's sign-in, and only reads. The bundle goes to standard output and nothing else does;
// what it did and what the cloud refused go to standard error.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/user"
	"strconv"
	"strings"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	collect "github.com/CloudArq-net/cloudarq/internal/collect/aws"
	"github.com/CloudArq-net/cloudarq/internal/collect/azure"
	"github.com/CloudArq-net/cloudarq/internal/collect/gcp"
)

// version is set at release, by the linker.
var version = "dev"

const (
	exitWhole   = 0
	exitFailed  = 1 // no bundle: the account or tenant could not be learned
	exitUsage   = 2
	exitPartial = 3 // a bundle, with something refused or capped
)

// defaultRegion is where STS is asked when nothing names a region. IAM is
// global, STS answers GetCallerIdentity in every region of a partition, and
// Organizations answers from one endpoint in each partition, which the
// region's partition picks.
const defaultRegion = "us-east-1"

// awsBounds are how long a whole AWS collection may take: run without
// --last-use, whose ten pages of roles take seconds, so that a run still going
// after it is waiting on something that will not answer, and lastUse with it,
// which asks three calls or more of each role. Tests shorten them.
var awsBounds = struct{ run, lastUse time.Duration }{10 * time.Minute, 30 * time.Minute}

// mostBundle is the most bytes the engine reads of a bundle, its own
// MaxBundleBytes (internal/report/findings.go). Tests lower it.
var mostBundle = 64 << 20

// azureBounds are how long the Azure collector waits. run bounds a whole
// collection: unlike AWS's ten pages of roles, its calls grow with the
// tenant, one for every application and every managed identity, and
// Microsoft's throttling can ask each to wait a minute three times over, so
// ten minutes would stop the read of a large tenant that is only long; a
// run that reaches it writes no bundle, since which doors were read by then
// would depend on timing. call bounds one call to Microsoft, so a
// connection that hangs fails that call, as a refusal the bundle names, and
// not the run. Tests shorten them.
var azureBounds = struct{ run, call time.Duration }{time.Hour, time.Minute}

// azureEndpoints are where the Azure collector calls: Microsoft's public
// cloud, whose tokens the Azure CLI gives by default. Tests stand in for it.
var azureEndpoints = struct{ graph, arm string }{azure.GraphBase, azure.ARMBase}

// gcpBounds are how long the Google Cloud collector waits, as azureBounds
// are for Azure's: its calls grow with the project, one for each pool,
// service account and role, and a run that reaches the bound writes no
// bundle. call bounds one call to Google, so a connection that hangs fails
// that call, as a refusal the bundle names. Tests shorten them.
var gcpBounds = struct{ run, call time.Duration }{time.Hour, time.Minute}

// gcpEndpoints are where the Google Cloud collector calls: Google's public
// APIs, whose tokens the Google Cloud CLI gives. Tests stand in for them.
var gcpEndpoints = struct{ resourceManager, iam, cloudAsset string }{gcp.ResourceManagerBase, gcp.IAMBase, gcp.CloudAssetBase}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func usage(w io.Writer) {
	fmt.Fprint(w, `usage: cloudarq-collect aws [--profile NAME] [--region REGION] [--last-use] [--explain] > estate.json
       cloudarq-collect azure [--tenant TENANT] [--explain] > tenant.json
       cloudarq-collect gcp --project PROJECT [--explain] > project.json

aws reads the AWS account your credentials belong to - who it is, its roles
and their trust policies, its alias, the AWS Organization it is in and the keys
its SAML sign-in providers sign with - and writes them as one bundle on standard
output. It only reads, with your own credentials from AWS's standard chain.

  --profile NAME    the profile to use, as the AWS CLI's --profile
  --region REGION   the region to ask STS in, whose partition is the one
                    asked; IAM is global
  --last-use        also ask iam:GetRole of each role, for when AWS last
                    recorded it used and in which Region, and its
                    permissions boundary; and run IAM's service
                    last-accessed job for each, for which services it was
                    used with (at least the last 400 days, or since AWS
                    began to track the Region); three calls or more per role.
                    A bundle this makes larger than the 64 MB cloudarq reads
                    is written without the services, and one still larger
                    without anything this adds; standard error says which

azure reads the Entra tenant the Azure CLI is signed in to - its application
registrations and their federated identity credentials, which of them are
agentIdentityBlueprint objects and the agentIdentity objects each created, the
service principals of applications other organisations registered with the
application permissions and delegated permission grants each holds, and the
user-assigned managed identities of every subscription Azure Resource Manager
lists for the sign-in, with theirs, and each one's Azure Lighthouse
delegations - from Microsoft Graph and Azure Resource Manager in Microsoft's
public cloud, and writes them as one bundle on standard output. It only reads, with access tokens from your own az login, and never
asks for an application's client secrets or certificates.

  --tenant TENANT   the tenant's ID, a GUID, as az's --tenant; without it,
                    az's default tenant

gcp reads one Google Cloud project - the folders and organisation above it,
its workload identity pools and their providers, its service accounts, the
allow policy of each of those, the permissions of each role those policies
give a pool's principals, and what Cloud Asset finds bound to a pool on the
project's resources - and writes them as one bundle on standard output. It
only reads, with an access token from your own gcloud sign-in, and writes
each policy member that can name a person with its value as (removed).

  --project PROJECT the project's ID or number

  --explain         name every call on standard error before it is made
  --version         print the version and exit
`)
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "--version" || args[0] == "-version") {
		fmt.Fprintln(stdout, "cloudarq-collect", version)
		return exitWhole
	}
	if len(args) > 0 {
		switch args[0] {
		case "aws":
			return runAWS(args[1:], stdout, stderr)
		case "azure":
			return runAzure(args[1:], stdout, stderr)
		case "gcp":
			return runGCP(args[1:], stdout, stderr)
		}
	}
	usage(stderr)
	return exitUsage
}

func runAWS(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("cloudarq-collect aws", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { usage(stderr) }
	profile := flags.String("profile", "", "the profile to use")
	region := flags.String("region", "", "the region to ask STS in")
	explain := flags.Bool("explain", false, "name every call before it is made")
	lastUse := flags.Bool("last-use", false, "ask when each role was last used, and with which services")
	if err := flags.Parse(args); err != nil {
		return exitUsage
	}
	if flags.NArg() != 0 {
		fmt.Fprintf(stderr, "cloudarq-collect: aws takes no arguments, only flags; %+q was given\n", flags.Arg(0))
		usage(stderr)
		return exitUsage
	}

	bound := awsBounds.run
	if *lastUse {
		bound = awsBounds.lastUse
	}
	ctx, cancel := context.WithTimeout(context.Background(), bound)
	defer cancel()
	options := []func(*config.LoadOptions) error{config.WithAppID("cloudarq-collect")}
	if *profile != "" {
		options = append(options, config.WithSharedConfigProfile(*profile))
	}
	if *region != "" {
		options = append(options, config.WithRegion(*region))
	}
	settings, err := config.LoadDefaultConfig(ctx, options...)
	if err != nil {
		fmt.Fprintln(stderr, "cloudarq-collect: the AWS settings could not be read:", err)
		return exitFailed
	}
	if settings.Region == "" {
		settings.Region = defaultRegion
	}

	reader := collect.Reader{
		STS:           sts.NewFromConfig(settings),
		IAM:           iam.NewFromConfig(settings),
		Organizations: organizations.NewFromConfig(settings),
		Clock:         time.Now,
		Collector:     "cloudarq-collect " + version,
		Home:          homeDir(),
		LastUse:       *lastUse,
	}
	if *explain {
		reader.Explain = stderr
	}
	bundle, err := reader.Collect(ctx)
	if err != nil {
		fmt.Fprintln(stderr, "cloudarq-collect:", withoutControls(err.Error()))
		if errors.Is(err, context.DeadlineExceeded) {
			fmt.Fprintf(stderr, "cloudarq-collect: the collection was stopped after %s\n", bound)
		}
		return exitFailed
	}
	err = bundle.Encode(upToTheMost{stdout})
	var large tooLarge
	if *lastUse && errors.As(err, &large) {
		// where the services make the bundle too large, they go first
		bundle.WithoutServices()
		if err = bundle.Encode(upToTheMost{stdout}); err == nil {
			fmt.Fprintf(stderr, "cloudarq-collect: with which services each role was used is not in the bundle, which would have been %d bytes, and cloudarq reads at most %d (%d MB)\n", int(large), mostBundle, mostBundle>>20)
		}
	}
	if *lastUse && errors.As(err, &large) {
		// and then all of it, so that this is a run without --last-use
		bundle.WithoutLastUse()
		if err = bundle.Encode(upToTheMost{stdout}); err == nil {
			fmt.Fprintf(stderr, "cloudarq-collect: nothing --last-use reads is in the bundle, which would have been %d bytes without the services too, and cloudarq reads at most %d (%d MB)\n", int(large), mostBundle, mostBundle>>20)
			*lastUse = false
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "cloudarq-collect: the bundle could not be written:", err)
		return exitFailed
	}
	return report(stderr, bundle, *lastUse)
}

// report says on standard error what the bundle holds, and what it lacks.
// The account, its alias, its Organization's ID and management account, a
// refusal's code and message, and the role ARN a limit can quote are what
// AWS answered, so each is printed without the characters a terminal acts
// on; the bundle keeps them as answered.
func report(stderr io.Writer, bundle collect.Bundle, lastUse bool) int {
	name := withoutControls(bundle.Account)
	if bundle.Alias != nil {
		name = fmt.Sprintf("%s (%s)", name, withoutControls(sdk.ToString(bundle.Alias)))
	}
	fmt.Fprintf(stderr, "cloudarq-collect: account %s: %s in %s\n", name, counted(bundle.Roles(), "role", "roles"), counted(len(bundle.Pages), "page", "pages"))
	switch o := bundle.Organization; o.Status {
	case "member":
		fmt.Fprintf(stderr, "cloudarq-collect: in AWS Organization %s, whose management account is %s\n", withoutControls(o.ID), withoutControls(o.ManagementAccount))
	case "not-a-member":
		fmt.Fprintln(stderr, "cloudarq-collect: not in an AWS Organization")
	}
	for _, refused := range bundle.Refused {
		fmt.Fprintf(stderr, "cloudarq-collect: AWS refused %s: %s: %s\n", refused.Call, withoutControls(refused.Code), withoutControls(refused.Message))
	}
	for _, limit := range bundle.Limits {
		fmt.Fprintln(stderr, "cloudarq-collect:", withoutControls(limit))
	}
	// which roles, and why of each, the bundle says on the role
	uses, services := bundle.NotRead()
	if uses > 0 {
		fmt.Fprintf(stderr, "cloudarq-collect: the last use of %d of %s was not read, and the bundle says why on each\n", uses, counted(bundle.Roles(), "role", "roles"))
	}
	if services > 0 {
		fmt.Fprintf(stderr, "cloudarq-collect: which services were used was not read for %d of %s, and the bundle says why on each\n", services, counted(bundle.Roles(), "role", "roles"))
	}
	if n, of := bundle.ProvidersNotRead(); n > 0 {
		fmt.Fprintf(stderr, "cloudarq-collect: the keys of %d of %s were not read, and the bundle says why on each\n", n, counted(of, "sign-in provider", "sign-in providers"))
	}
	if !bundle.Partial() {
		return exitWhole
	}
	if lastUse {
		fmt.Fprintln(stderr, "cloudarq-collect: the bundle is partial, and says what it lacks; a whole read needs iam:ListRoles, iam:ListAccountAliases, iam:ListSAMLProviders, iam:GetSAMLProvider, organizations:DescribeOrganization and, with --last-use, iam:GetRole, iam:GenerateServiceLastAccessedDetails and iam:GetServiceLastAccessedDetails")
		return exitPartial
	}
	fmt.Fprintln(stderr, "cloudarq-collect: the bundle is partial, and says what it lacks; a whole read needs iam:ListRoles, iam:ListAccountAliases, iam:ListSAMLProviders, iam:GetSAMLProvider and organizations:DescribeOrganization")
	return exitPartial
}

func runAzure(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("cloudarq-collect azure", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { usage(stderr) }
	tenant := flags.String("tenant", "", "the tenant's ID")
	explain := flags.Bool("explain", false, "name every call before it is made")
	if err := flags.Parse(args); err != nil {
		return exitUsage
	}
	if flags.NArg() != 0 {
		fmt.Fprintf(stderr, "cloudarq-collect: azure takes no arguments, only flags; %+q was given\n", flags.Arg(0))
		usage(stderr)
		return exitUsage
	}
	if *tenant != "" && !azure.IsGUID(*tenant) {
		fmt.Fprintf(stderr, "cloudarq-collect: --tenant takes the tenant's ID, a GUID; %+q is not one\n", *tenant)
		usage(stderr)
		return exitUsage
	}

	ctx, cancel := context.WithTimeout(context.Background(), azureBounds.run)
	defer cancel()
	reader := azure.Reader{
		Tokens:    azure.AzureCLI{Tenant: *tenant},
		Client:    &http.Client{Timeout: azureBounds.call},
		Graph:     azureEndpoints.graph,
		ARM:       azureEndpoints.arm,
		Clock:     time.Now,
		Collector: "cloudarq-collect " + version,
		Home:      homeDir(),
	}
	if *explain {
		reader.Explain = stderr
	}
	bundle, err := reader.Collect(ctx)
	if err != nil {
		fmt.Fprintln(stderr, "cloudarq-collect:", err)
		if errors.Is(err, context.DeadlineExceeded) {
			fmt.Fprintf(stderr, "cloudarq-collect: the collection was stopped after %s, and no bundle is written\n", azureBounds.run)
		}
		return exitFailed
	}
	if err := bundle.Encode(upToTheMost{stdout}); err != nil {
		fmt.Fprintln(stderr, "cloudarq-collect: the bundle could not be written:", err)
		return exitFailed
	}
	return reportAzure(stderr, bundle)
}

// reportAzure says on standard error what an Azure bundle holds, and what
// it lacks. The subscriptions counted are those ARM listed, which are only
// those the sign-in has been granted access to, so the count claims nothing
// of any other, and a bundle whose subscriptions ARM answered says so in a
// limit and is partial: no Azure read exits 0. So the partial line names
// what a read with nothing refused needs, as Google Cloud's does, and not
// a whole read, which no permission reaches.
//
// The permissions the partial line names are Microsoft's words for each
// read: Application.Read.All is the least privileged Graph permission for
// listing applications (https://learn.microsoft.com/en-us/graph/api/application-list)
// and an application's federated identity credentials, for which
// Microsoft documents the built-in roles "A non-admin member user with
// default user permissions - for applications they own", "Application
// Developer - for applications they own", "Cloud Application
// Administrator" and "Application Administrator"
// (https://learn.microsoft.com/en-us/graph/api/federatedidentitycredential-list?view=graph-rest-beta).
// AgentIdentityBlueprint.Read.All is the least privileged permission that
// page names for an agentIdentityBlueprint's credentials, and the one
// https://learn.microsoft.com/en-us/graph/api/agentidentityblueprint-list?view=graph-rest-1.0
// names for listing them; AgentIdentity.Read.All is the one
// https://learn.microsoft.com/en-us/graph/api/agentidentity-list?view=graph-rest-1.0
// names for listing agentIdentity objects (each read 2026-10-10). For
// service principals, the least privileged permission each page names is
// "Application.Read.All" for listing them
// (https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0),
// for listing one's app role assignments
// (https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list-approleassignments?view=graph-rest-1.0)
// and for getting one
// (https://learn.microsoft.com/en-us/graph/api/serviceprincipal-get?view=graph-rest-1.0),
// and "Directory.Read.All" for listing one's delegated permission grants
// (https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list-oauth2permissiongrants?view=graph-rest-1.0),
// each read 2026-10-10, delegated and application alike. Each of
// those three pages says that anyone who is not an owner needs, in
// delegated scenarios, a built-in role it names, the same one on all three,
// and the line says so without naming it.
// The Azure role is the one azure.RoleActions holds: the action of each
// call the collector makes of Resource Manager, and three held for reads it
// does not make, each a read, which Azure defines as a GET, so the role
// changes nothing. Assigned at the tenant's root management group, it holds
// on every subscription: "Lower levels inherit role permissions from higher
// levels"
// (https://learn.microsoft.com/en-us/azure/role-based-access-control/scope-overview,
// read 2026-10-11). The partial line names the role as the next line gives
// it, on each subscription, and the next line, azureGrant, writes it out.
// Whether any other role can list federated credentials, Global Reader
// among them, Microsoft's pages do not say, and neither does this line.
func reportAzure(stderr io.Writer, bundle azure.Bundle) int {
	applications, identities := bundle.Doors()
	credentials := 0
	for _, app := range bundle.Applications.Items {
		credentials += len(app.Credentials.Items)
	}
	for _, sub := range bundle.Subscriptions.Items {
		for _, identity := range sub.Identities.Items {
			credentials += len(identity.Credentials.Items)
		}
	}
	blueprints := "1 of them known to be an agentIdentityBlueprint"
	if n := bundle.KnownBlueprints(); n != 1 {
		blueprints = fmt.Sprintf("%d of them known to be agentIdentityBlueprint objects", n)
	}
	definitions, assignments := 0, 0
	for _, sub := range bundle.Subscriptions.Items {
		definitions += len(sub.RegistrationDefinitions.Items)
		assignments += len(sub.RegistrationAssignments.Items)
	}
	principals := bundle.ServicePrincipals
	others := principals.Counted.ManagedIdentity + principals.Counted.Legacy + principals.Counted.ServiceIdentity + principals.Counted.SocialIdp
	listed := len(principals.Vendors) + principals.Counted.ThisTenant + principals.Counted.Microsoft + others
	fmt.Fprintf(stderr, "cloudarq-collect: tenant %s: %s, %s; %s Graph listed; %s Graph listed (vendors %d, Microsoft %d, this tenant %d, other types %d); %s in %s ARM listed; %s; %s and %s ARM listed in them\n", bundle.Tenant,
		counted(applications, "application", "applications"), blueprints,
		counted(len(bundle.AgentIdentities.Items), "agentIdentity", "agentIdentity objects"),
		counted(listed, "service principal", "service principals"), len(principals.Vendors), principals.Counted.Microsoft, principals.Counted.ThisTenant, others,
		counted(identities, "managed identity", "managed identities"),
		counted(len(bundle.Subscriptions.Items), "subscription", "subscriptions"), counted(credentials, "federated credential", "federated credentials"),
		counted(definitions, "Azure Lighthouse registration definition", "Azure Lighthouse registration definitions"),
		counted(assignments, "registration assignment", "registration assignments"))
	for _, refused := range bundle.Refused {
		on := ""
		if refused.On != "" {
			on = " for " + withoutControls(refused.On)
		}
		if refused.Code == "Unanswered" {
			fmt.Fprintf(stderr, "cloudarq-collect: %s%s was not read: %s\n", refused.Call, on, withoutControls(refused.Message))
			continue
		}
		fmt.Fprintf(stderr, "cloudarq-collect: Microsoft refused %s%s: %s: %s\n", refused.Call, on, withoutControls(refused.Code), withoutControls(refused.Message))
	}
	for _, limit := range bundle.Limits {
		fmt.Fprintln(stderr, "cloudarq-collect:", withoutControls(limit))
	}
	if !bundle.Partial() {
		return exitWhole
	}
	fmt.Fprintln(stderr, "cloudarq-collect: the bundle is partial, and says what it lacks; a read with nothing refused needs Microsoft Graph's Application.Read.All, "+
		"Directory.Read.All, AgentIdentityBlueprint.Read.All and AgentIdentity.Read.All, "+
		"one of the roles Microsoft documents for listing an application's federated identity credentials "+
		"(the application's owners, Cloud Application Administrator and Application Administrator), "+
		"the role it documents for anyone but their owners to read agentIdentityBlueprint and agentIdentity objects, "+
		"and the Azure role the next line gives, on each subscription")
	fmt.Fprintln(stderr, azureGrant)
	return exitPartial
}

// azureGrant is the line after an Azure read's partial line: the Azure role
// and the Microsoft Graph application permissions an application reading a
// tenant is granted, written out from the tables a test of the azure
// package holds every call of the collector to, so the line names what that
// test holds and nothing else. Of the two permissions for a vendor's
// delegated permission grants, which one the set holds is not decided yet,
// and the line says what Microsoft's page says of each.
var azureGrant = "cloudarq-collect: to read as an application, grant it an Azure role of the read actions " + listed(azure.RoleActions) +
	", at the tenant's root management group or on each subscription, and Microsoft Graph's application permissions " + listed(azure.GraphPermissions) +
	", with, for a vendor's delegated permission grants, " + azure.ConsentGrantPermissions.Documented +
	", the least privileged permission Microsoft's page for listing them names, or " + azure.ConsentGrantPermissions.Narrower +
	", which that page does not name and which is being checked: which of the two is not decided yet"

// listed writes items as a list in words: "a", "a and b", "a, b and c".
func listed(items []string) string {
	if len(items) < 2 {
		return strings.Join(items, "")
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}

func runGCP(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("cloudarq-collect gcp", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { usage(stderr) }
	project := flags.String("project", "", "the project's ID or number")
	explain := flags.Bool("explain", false, "name every call before it is made")
	if err := flags.Parse(args); err != nil {
		return exitUsage
	}
	if flags.NArg() != 0 {
		fmt.Fprintf(stderr, "cloudarq-collect: gcp takes no arguments, only flags; %+q was given\n", flags.Arg(0))
		usage(stderr)
		return exitUsage
	}
	if !gcp.IsProjectID(*project) && !gcp.IsProjectNumber(*project) {
		fmt.Fprintf(stderr, "cloudarq-collect: --project takes the project's ID or number; %+q is neither\n", *project)
		usage(stderr)
		return exitUsage
	}

	ctx, cancel := context.WithTimeout(context.Background(), gcpBounds.run)
	defer cancel()
	reader := gcp.Reader{
		Project:         *project,
		Tokens:          gcp.GoogleCloudCLI{},
		Client:          &http.Client{Timeout: gcpBounds.call},
		ResourceManager: gcpEndpoints.resourceManager,
		IAM:             gcpEndpoints.iam,
		CloudAsset:      gcpEndpoints.cloudAsset,
		Clock:           time.Now,
		Collector:       "cloudarq-collect " + version,
	}
	if *explain {
		fmt.Fprintln(stderr, "cloudarq-collect: "+gcpAlwaysPartial)
		fmt.Fprintln(stderr, "cloudarq-collect: "+gcpNeeds)
		reader.Explain = stderr
	}
	bundle, err := reader.Collect(ctx)
	if err != nil {
		fmt.Fprintln(stderr, "cloudarq-collect:", withoutControls(err.Error()))
		if errors.Is(err, context.DeadlineExceeded) {
			fmt.Fprintf(stderr, "cloudarq-collect: the collection was stopped after %s, and no bundle is written\n", gcpBounds.run)
		}
		return exitFailed
	}
	if err := bundle.Encode(upToTheMost{stdout}); err != nil {
		fmt.Fprintln(stderr, "cloudarq-collect: the bundle could not be written:", err)
		return exitFailed
	}
	return reportGCP(stderr, bundle)
}

// gcpAlwaysPartial says why no read of a project is whole: Google says
// "Not all asset types are searchable"
// (https://docs.cloud.google.com/asset-inventory/docs/searching-iam-policies),
// so every bundle holds a line saying what the search may not reach, or
// that it was not answered whole. It says too what the collector's query
// was observed to find, naming no binding (gcp's assetQuery), and what it
// does not look for: Google returns only the bindings a query matches, and
// a binding to anyone, or to a Kubernetes service account in GKE's
// spelling, holds no word the query names (gcp's assetsReach).
const gcpAlwaysPartial = "a read of a project is always partial: Cloud Asset's search, the only read of the policies set on the project's resources, " +
	"reaches only the asset types it can search, so every bundle says so in limits, and the collector exits 3 for every bundle it writes; " +
	"its query was observed to find a workload identity pool's principal:// and principalSet:// members alike, and one whose subject holds a percent escape; " +
	"and Google returns only the bindings a query matches, and the query names workload identity pools alone, so a binding on a resource to allUsers, " +
	"allAuthenticatedUsers, principalSet://goog/public:all or a Kubernetes service account written serviceAccount:PROJECT_ID.svc.id.goog[NAMESPACE/KSA_NAME] " +
	"is not looked for"

// gcpNeeds is what a read of a project with nothing refused needs, in the
// words of Google's pages and no more. roles/iam.securityReviewer "Provides
// permissions to list all resources and allow policies on them"
// (https://docs.cloud.google.com/iam/docs/roles-permissions/iam), and its
// permissions include those to list pools and providers, to get a service
// account's allow policy and, on Resource Manager's page
// (https://docs.cloud.google.com/iam/docs/roles-permissions/resourcemanager),
// those to get the allow policies of a project, a folder and an
// organisation. projects.get says "The caller must have
// resourcemanager.projects.get permission for this project"
// (https://docs.cloud.google.com/resource-manager/reference/rest/v3/projects/get).
// For Cloud Asset, "To view asset metadata: Cloud Asset Viewer
// (roles/cloudasset.viewer) Service Usage Consumer
// (roles/serviceusage.serviceUsageConsumer)", granted "on the organization,
// folder, or project", and "Enable the Cloud Asset Inventory API in the
// project you're running Cloud Asset Inventory commands from"
// (https://docs.cloud.google.com/asset-inventory/docs/roles-permissions,
// https://docs.cloud.google.com/asset-inventory/docs/searching-iam-policies,
// both last updated 2026-10-07, read 2026-10-09). The search names the
// project scanned as its quota project, of which "The caller must have
// serviceusage.services.use permission on the project"
// (https://docs.cloud.google.com/apis/docs/system-parameters, last updated
// 2026-10-07, read 2026-10-09), so it is run from that project, and both
// roles and the API are needed there. The permissions of folders.get and
// roles.get are not on the pages read, and the line does not name them.
const gcpNeeds = "a read with nothing refused needs roles/iam.securityReviewer, which Google says \"Provides permissions to list all resources and allow policies on them\", " +
	"on the project, each folder above it and its organisation; resourcemanager.projects.get on the project; " +
	"and, for Cloud Asset's search, Cloud Asset Viewer (roles/cloudasset.viewer) and Service Usage Consumer (roles/serviceusage.serviceUsageConsumer) on the project, " +
	"with the Cloud Asset Inventory API enabled in it, since the search names it as its quota project; folders.get and roles.get read the folders above the project and the roles bound, " +
	"and every getIamPolicy is a read, which Google defines as a POST"

// reportGCP says on standard error what a Google Cloud bundle holds, how
// many members of each policy it wrote (removed), and what it lacks. Every
// bundle the collector writes holds a line on what Cloud Asset's search
// does not reach, or on the search not answered whole, so every read of a
// project is partial, and says so, as every read of an Entra tenant is.
func reportGCP(stderr io.Writer, bundle gcp.Bundle) int {
	name := bundle.Project.ID
	if name == "" {
		name = bundle.Project.Number
	} else if bundle.Project.Number != "" {
		name += " (" + bundle.Project.Number + ")"
	}
	providers, policies := 0, 0
	for _, pool := range bundle.Pools.Items {
		providers += len(pool.Providers.Items)
	}
	for _, account := range bundle.ServiceAccounts.Items {
		if account.Policy.Status == gcp.StatusRead {
			policies++
		}
	}
	fmt.Fprintf(stderr, "cloudarq-collect: project %s: %s with %s; %s, %d of their allow policies read; %s; %s above it; Cloud Asset %s\n",
		withoutControls(name), counted(len(bundle.Pools.Items), "workload identity pool", "workload identity pools"), counted(providers, "provider", "providers"),
		counted(len(bundle.ServiceAccounts.Items), "service account", "service accounts"), policies,
		counted(len(bundle.Roles.Items), "role read", "roles read"), counted(len(bundle.Ancestors.Items), "folder or organisation", "folders or organisations"),
		map[string]string{gcp.StatusRead: "answered", gcp.StatusPartial: "answered in part", gcp.StatusRefused: "did not answer"}[bundle.Assets.Status])
	for _, refused := range bundle.Refused {
		on := ""
		if refused.On != "" {
			on = " for " + withoutControls(refused.On)
		}
		if refused.Status == "" {
			fmt.Fprintf(stderr, "cloudarq-collect: %s%s was not read: %s\n", refused.Call, on, withoutControls(refused.Why))
			continue
		}
		said := []string{strconv.Itoa(refused.Code) + " " + refused.Status}
		for _, part := range []string{refused.Reason, refused.Service, refused.Permission} {
			if part != "" {
				said = append(said, part)
			}
		}
		// A refusal Google answered carries a why only where the collector
		// knows the answer is the one Google gives everyone, a deleted pool's
		// providers; it follows Google's words.
		why := ""
		if refused.Why != "" {
			why = "; " + refused.Why
		}
		fmt.Fprintf(stderr, "cloudarq-collect: Google refused %s%s: %s\n", refused.Call, on, withoutControls(strings.Join(said, ", ")+why))
	}
	for _, people := range bundle.People {
		fmt.Fprintln(stderr, "cloudarq-collect:", withoutControls(people.Line()))
	}
	for _, limit := range bundle.Limits {
		fmt.Fprintln(stderr, "cloudarq-collect:", withoutControls(limit))
	}
	if !bundle.Partial() {
		return exitWhole
	}
	fmt.Fprintln(stderr, "cloudarq-collect: the bundle is partial, and says what it lacks; "+gcpNeeds)
	return exitPartial
}

// upToTheMost writes a bundle, which its Encode writes whole in one call, and
// writes nothing of one larger than the engine reads.
type upToTheMost struct{ io.Writer }

func (w upToTheMost) Write(bundle []byte) (int, error) {
	if len(bundle) > mostBundle {
		return 0, tooLarge(len(bundle))
	}
	return w.Writer.Write(bundle)
}

// tooLarge is the bytes of a bundle that upToTheMost did not write.
type tooLarge int

func (n tooLarge) Error() string {
	return fmt.Sprintf("it is %d bytes, and cloudarq reads a bundle of at most %d (%d MB)", int(n), mostBundle, mostBundle>>20)
}

// withoutControls is text without the characters a terminal acts on
// rather than shows: the C0 controls, line breaks among them, DEL and the
// C1 controls. A refusal's code, message and door, and a limit, quote what
// AWS, Microsoft or Google answered, and on a terminal an escape sequence
// in them could retitle or clear it, and a line break could draw a line the
// collector never wrote. The bundle keeps them as answered, escaped by its
// JSON.
func withoutControls(text string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return -1
		}
		return r
	}, text)
}

// homeDir is the home directory the SDK reads its files under, found by the
// SDK's own rule, so that the home the collector takes out of the SDK's
// words is the one those words name: the operating system's answer, $HOME
// on Unix, and when that is empty, the home of the account the collector
// runs as. An error from either is an empty answer, as it is to the SDK.
func homeDir() string {
	if home, _ := os.UserHomeDir(); home != "" {
		return home
	}
	if account, err := user.Current(); err == nil {
		return account.HomeDir
	}
	return ""
}

// counted is n and its noun, singular or plural.
func counted(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
