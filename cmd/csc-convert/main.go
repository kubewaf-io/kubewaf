/*
Copyright 2025 Buzz-IT GmbH.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Command csc-convert writes CrowdSecCollection and SecRule manifests from CrowdSec hub YAML.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	wafv1alpha1 "github.com/kubewaf-io/kubewaf/api/waf/v1alpha1"
	"github.com/kubewaf-io/kubewaf/internal/cscconvert"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func main() {
	namespace := flag.String("namespace", "", "metadata.namespace; empty omits it")
	name := flag.String("name", "", "metadata.name; default is the CrowdSec name as a DNS-1123 label")
	output := flag.String("output", "", "file or directory; stdout when empty or -")
	flag.StringVar(output, "o", "", "file or directory; stdout when empty or -")
	allowed := flag.String("allowed-namespaces", "", "Same, All, or Selector")
	dataDir := flag.String("data-dir", "", "local hub-data checkout; dest_file is read here before source_url is fetched")
	includeCRS := flag.Bool("include-crs", false, "also convert crowdsecurity/crs and crowdsecurity/crs-4.31")
	var labels, selectors stringList
	flag.Var(&labels, "label", "metadata label key=value (repeatable)")
	flag.Var(&selectors, "namespace-selector", "matchLabels key=value; only with Selector")
	flag.Parse()
	opt := cscconvert.Options{Namespace: *namespace, Name: *name, DataDir: *dataDir, IncludeCRS: *includeCRS}
	var err error
	if opt.Labels, err = pairs(labels); err != nil {
		log.Fatal(err)
	}
	if *allowed != "" {
		opt.AllowedNamespaces, err = access(*allowed, selectors)
		if err != nil {
			log.Fatal(err)
		}
	}
	paths := flag.Args()
	if len(paths) == 0 {
		paths = []string{"-"}
	}
	out, err := cscconvert.Convert(paths, opt)
	if err != nil {
		log.Fatal(err)
	}
	for _, warning := range out.Warnings {
		fmt.Fprintf(os.Stderr, "warning: %s\n", warning)
	}
	if err := emit(*output, out); err != nil {
		log.Fatal(err)
	}
}

func emit(output string, out cscconvert.Output) error {
	if output == "" || output == "-" {
		raw, err := out.MarshalAll()
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(raw)
		return err
	}
	lower := strings.ToLower(output)
	if strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml") {
		raw, err := out.MarshalAll()
		if err != nil {
			return err
		}
		return os.WriteFile(output, raw, 0o644)
	}
	return out.WriteFiles(output)
}

func access(from string, selectors stringList) (wafv1alpha1.AllowedNamespaces, error) {
	switch from {
	case "Same", "All":
		if len(selectors) > 0 {
			return wafv1alpha1.AllowedNamespaces{}, fmt.Errorf("--namespace-selector is only valid with Selector")
		}
		return wafv1alpha1.AllowedNamespaces{From: wafv1alpha1.FromNamespaces(from)}, nil
	case "Selector":
		match, err := pairs(selectors)
		if err != nil {
			return wafv1alpha1.AllowedNamespaces{}, err
		}
		if len(match) == 0 {
			return wafv1alpha1.AllowedNamespaces{}, fmt.Errorf("selector requires --namespace-selector key=value")
		}
		return wafv1alpha1.AllowedNamespaces{
			From:     wafv1alpha1.NamespacesFromSelector,
			Selector: &metav1.LabelSelector{MatchLabels: match},
		}, nil
	default:
		return wafv1alpha1.AllowedNamespaces{}, fmt.Errorf("--allowed-namespaces must be Same, All, or Selector")
	}
}

func pairs(in []string) (map[string]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := map[string]string{}
	for _, item := range in {
		k, v, ok := strings.Cut(item, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("want key=value, got %q", item)
		}
		out[k] = v
	}
	return out, nil
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}
