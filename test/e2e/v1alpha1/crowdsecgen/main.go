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

// Command crowdsecgen writes the chart skip list, the e2e RuleSet attachment,
// and the request table from the vendored hub rules.
package main

import (
	"flag"
	"log"
	"os"
	"path/filepath"

	"github.com/kubewaf-io/kubewaf/internal/crowdsec/hubload"
)

func main() {
	skip := flag.String("skip", "", "write the chart skip list here")
	out := flag.String("out", "", "directory for attach.yaml and probes.tsv")
	flag.Parse()
	cases, err := hubload.Load()
	if err != nil {
		log.Fatal(err)
	}
	if *skip != "" {
		if err := os.WriteFile(*skip, []byte(hubload.SkipFile(cases)), 0o644); err != nil {
			log.Fatal(err)
		}
	}
	if *out == "" {
		return
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		log.Fatal(err)
	}
	attach, err := hubload.AttachYAML(cases)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(*out, "attach.yaml"), attach, 0o644); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(*out, "probes.tsv"), []byte(hubload.Probes(cases)), 0o644); err != nil {
		log.Fatal(err)
	}
}
