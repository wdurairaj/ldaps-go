package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"net/url"
	"os"

	ldap "github.com/go-ldap/ldap/v3"
)

const (
	ldapURL  = "ldaps://localhost:6360"
	bindDN   = "uid=admin,ou=people,dc=example,dc=com"
	password = "admin123"

	searchBase = "dc=example,dc=com"
	username   = "john.doe@example.com"
)

func main() {
	// Load CA certificate
	caCert, err := os.ReadFile("ca.crt")
	if err != nil {
		panic(err)
	}

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caCert) {
		panic("failed to load CA certificate")
	}

	tlsConfig := &tls.Config{
		RootCAs:    caPool,
		MinVersion: tls.VersionTLS12,
	}

	// Connect to LDAP server
	conn, err := ldap.DialURL(ldapURL, ldap.DialWithTLSConfig(tlsConfig))

	if err != nil {
		panic(fmt.Errorf("LDAP connection failed: %w", err))
	}
	defer conn.Close()

	// // Enable automatic referral following
	// conn.SetOption(ldap.OptFollowReferrals, true)

	// Bind using service account
	err = conn.Bind(bindDN, password)
	if err != nil {
		panic(fmt.Errorf("LDAP bind failed: %w", err))
	}

	// Build LDAP search request
	searchRequest := ldap.NewSearchRequest(
		searchBase,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		"(mail="+ldap.EscapeFilter(username)+")",
		[]string{"dn", "cn", "mail", "userPrincipalName"},
		nil,
	)

	// Execute with a max depth of 3 hops and a map to guard against loops
	visitedURLs := make(map[string]bool)
	entries, err := SearchWithReferrals(conn, searchRequest, bindDN, password, 3, visitedURLs)
	if err != nil {
		log.Fatalf("Error during execution: %v", err)
	}
	fmt.Printf("Successfully pulled %d total matching entries across all domains.\n", len(entries))
	for _, entry := range entries {
		fmt.Printf("DN: %s\n", entry.DN)
		for _, attr := range entry.Attributes {
			fmt.Printf("  %s: %v\n", attr.Name, attr.Values)
		}
	}
}

// SearchWithReferrals wraps the search and recursively handles referrals up to a maxHop limit
func SearchWithReferrals(
	conn ldap.Client,
	searchReq *ldap.SearchRequest,
	bindDN, bindPassword string,
	maxHops int,
	visited map[string]bool,
) ([]*ldap.Entry, error) {

	// 1. Execute the primary search

	result, err := conn.Search(searchReq)
	if err != nil {
		return nil, fmt.Errorf("search failed: %w", err)
	}

	allEntries := append([]*ldap.Entry{}, result.Entries...)

	// 2. Base case: Stop if there are no referrals or if we hit the hop limit
	if len(result.Referrals) == 0 || maxHops <= 0 {
		return allEntries, nil
	}

	// 3. Process returned referrals
	for _, refURLStr := range result.Referrals {
		// Prevent loops by skipping already visited referral URLs
		if visited[refURLStr] {
			continue
		}
		visited[refURLStr] = true

		log.Printf("Chasing referral down: %s (Hops remaining: %d)", refURLStr, maxHops-1)

		// Parse the referral URL (e.g., ldap://://example.com)
		parsedURL, err := url.Parse(refURLStr)
		if err != nil {
			log.Printf("Failed to parse referral URL %s: %v", refURLStr, err)
			continue
		}

		// Connect to the referred server
		// Note: Use DialTLS if the referral specifies ldaps://
		refConn, err := ldap.DialURL(parsedURL.String())
		if err != nil {
			log.Printf("Failed to connect to referred server %s: %v", parsedURL.Host, err)
			continue
		}
		defer refConn.Close()

		// Re-authenticate against the new target server
		err = refConn.Bind(bindDN, bindPassword)
		if err != nil {
			log.Printf("Failed to bind to referred server %s: %v", parsedURL.Host, err)
			continue
		}

		// Prepare a new search request matching the referral target
		// (Often you use the base DN given by the referral path)
		refBaseDN := parsedURL.Path
		if len(refBaseDN) > 0 && refBaseDN[0] == '/' {
			refBaseDN = refBaseDN[1:] // Strip leading slash
		}
		if refBaseDN == "" {
			refBaseDN = searchReq.BaseDN
		}

		refSearchReq := ldap.NewSearchRequest(
			refBaseDN,
			searchReq.Scope,
			searchReq.DerefAliases,
			searchReq.SizeLimit,
			searchReq.TimeLimit,
			searchReq.TypesOnly,
			searchReq.Filter,
			searchReq.Attributes,
			searchReq.Controls,
		)

		// Recurse into the next step of the chain
		refEntries, err := SearchWithReferrals(refConn, refSearchReq, bindDN, bindPassword, maxHops-1, visited)
		if err != nil {
			log.Printf("Failed searching referral at %s: %v", parsedURL.Host, err)
			continue
		}

		allEntries = append(allEntries, refEntries...)
	}

	return allEntries, nil
}
