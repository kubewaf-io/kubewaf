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

package crowdsec

import (
	"github.com/prometheus/client_golang/prometheus"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
)

var collectionReady = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "kubewaf_crowdseccollection_ready",
	Help: "1 when a CrowdSecCollection is Ready, otherwise 0.",
}, []string{"namespace", "crowdseccollection"})

func init() {
	ctrlmetrics.Registry.MustRegister(collectionReady)
}

// SetReady records the Ready gauge for one CrowdSecCollection.
func SetReady(namespace, name string, ready bool) {
	value := 0.0
	if ready {
		value = 1
	}
	collectionReady.WithLabelValues(namespace, name).Set(value)
}

// Delete drops the gauge when the CrowdSecCollection is gone.
func Delete(namespace, name string) {
	collectionReady.DeleteLabelValues(namespace, name)
}
