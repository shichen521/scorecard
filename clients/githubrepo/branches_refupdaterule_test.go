// Copyright 2026 OpenSSF Scorecard Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package githubrepo

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shurcooL/githubv4"

	"github.com/ossf/scorecard/v5/clients"
)

const (
	testRulesetsResponse = `{"data":{"repository":{"defaultBranchRef":{"name":"main"},"rulesets":{"nodes":[]}}}}`

	// A token without admin permission gets a permission error for the
	// branchProtectionRule field, but refUpdateRule is still returned.
	testDefaultBranchRefUpdateRuleResponse = `{
		"data":{"repository":{"defaultBranchRef":{"name":"main","refUpdateRule":{
			"allowsDeletions":false,"allowsForcePushes":false,"requiredApprovingReviewCount":1,
			"requiresCodeOwnerReviews":false,"requiresLinearHistory":false,"requiredStatusCheckContexts":[]},
			"branchProtectionRule":null}}},
		"errors":[{"type":"FORBIDDEN","path":["repository","defaultBranchRef","branchProtectionRule"],
			"message":"Resource not accessible by integration"}]}`

	testDefaultBranchNoDataResponse = `{
		"data":{"repository":{"defaultBranchRef":{"name":"main","refUpdateRule":null,"branchProtectionRule":null}}},
		"errors":[{"type":"FORBIDDEN","path":["repository","defaultBranchRef","branchProtectionRule"],
			"message":"Resource not accessible by integration"}]}`

	testBranchRefUpdateRuleResponse = `{
		"data":{"repository":{"ref":{"name":"release","refUpdateRule":{
			"allowsDeletions":false,"allowsForcePushes":false,"requiredApprovingReviewCount":2,
			"requiresCodeOwnerReviews":true,"requiresLinearHistory":false,"requiredStatusCheckContexts":["ci"]},
			"branchProtectionRule":null}}},
		"errors":[{"type":"FORBIDDEN","path":["repository","ref","branchProtectionRule"],
			"message":"Resource not accessible by integration"}]}`

	testBranchNoDataResponse = `{
		"data":{"repository":{"ref":null}},
		"errors":[{"type":"FORBIDDEN","path":["repository","ref","branchProtectionRule"],
			"message":"Resource not accessible by integration"}]}`
)

type testBranchesResponses struct {
	rulesets, defaultBranch, branch string
}

func newBranchesTestHandler(t *testing.T, responses testBranchesResponses) *branchesHandler {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Query string `json:"query"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decoding GraphQL request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var body string
		switch {
		case strings.Contains(req.Query, "rulesets"):
			body = responses.rulesets
		case strings.Contains(req.Query, "defaultBranchRef"):
			body = responses.defaultBranch
		default:
			body = responses.branch
		}
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte(body)); err != nil {
			t.Errorf("writing GraphQL response: %v", err)
		}
	}))
	t.Cleanup(server.Close)

	handler := &branchesHandler{
		graphClient: githubv4.NewEnterpriseClient(server.URL, server.Client()),
	}
	handler.init(context.Background(), &Repo{
		host:      "github.com",
		owner:     "owner",
		repo:      "repo",
		commitSHA: clients.HeadSHA,
	})
	return handler
}

func Test_branchesHandler_setup_usesRefUpdateRuleOnPermissionError(t *testing.T) {
	t.Parallel()
	handler := newBranchesTestHandler(t, testBranchesResponses{
		rulesets:      testRulesetsResponse,
		defaultBranch: testDefaultBranchRefUpdateRuleResponse,
	})
	if err := handler.setup(); err != nil {
		t.Fatalf("setup() returned unexpected error: %v", err)
	}
	ref := handler.defaultBranchRef
	if ref == nil || ref.Protected == nil || !*ref.Protected {
		t.Fatalf("expected a protected default branch, got %+v", ref)
	}
	if ref.BranchProtectionRule.PullRequestRule.RequiredApprovingReviewCount == nil ||
		*ref.BranchProtectionRule.PullRequestRule.RequiredApprovingReviewCount != 1 {
		t.Errorf("expected RequiredApprovingReviewCount=1, got %v",
			ref.BranchProtectionRule.PullRequestRule.RequiredApprovingReviewCount)
	}
}

func Test_branchesHandler_setup_reportsPermissionErrorWithoutData(t *testing.T) {
	t.Parallel()
	handler := newBranchesTestHandler(t, testBranchesResponses{
		rulesets:      testRulesetsResponse,
		defaultBranch: testDefaultBranchNoDataResponse,
	})
	err := handler.setup()
	if err == nil || !strings.Contains(err.Error(), "classic branch protection rules") {
		t.Fatalf("expected classic branch protection error, got %v", err)
	}
}

func Test_branchesHandler_query_usesRefUpdateRuleOnPermissionError(t *testing.T) {
	t.Parallel()
	handler := newBranchesTestHandler(t, testBranchesResponses{
		rulesets:      testRulesetsResponse,
		defaultBranch: testDefaultBranchRefUpdateRuleResponse,
		branch:        testBranchRefUpdateRuleResponse,
	})
	if err := handler.setup(); err != nil {
		t.Fatalf("setup() returned unexpected error: %v", err)
	}
	ref, err := handler.query("release")
	if err != nil {
		t.Fatalf("query() returned unexpected error: %v", err)
	}
	if ref == nil || ref.Protected == nil || !*ref.Protected {
		t.Fatalf("expected a protected branch, got %+v", ref)
	}
	if ref.Name == nil || *ref.Name != "release" {
		t.Errorf("expected branch name release, got %v", ref.Name)
	}
	if ref.BranchProtectionRule.PullRequestRule.RequiredApprovingReviewCount == nil ||
		*ref.BranchProtectionRule.PullRequestRule.RequiredApprovingReviewCount != 2 {
		t.Errorf("expected RequiredApprovingReviewCount=2, got %v",
			ref.BranchProtectionRule.PullRequestRule.RequiredApprovingReviewCount)
	}
}

func Test_branchesHandler_query_reportsPermissionErrorWithoutData(t *testing.T) {
	t.Parallel()
	handler := newBranchesTestHandler(t, testBranchesResponses{
		rulesets:      testRulesetsResponse,
		defaultBranch: testDefaultBranchRefUpdateRuleResponse,
		branch:        testBranchNoDataResponse,
	})
	if err := handler.setup(); err != nil {
		t.Fatalf("setup() returned unexpected error: %v", err)
	}
	_, err := handler.query("release")
	if err == nil || !strings.Contains(err.Error(), "classic branch protection rules") {
		t.Fatalf("expected classic branch protection error, got %v", err)
	}
}
