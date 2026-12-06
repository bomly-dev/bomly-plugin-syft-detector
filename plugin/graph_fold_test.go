//go:build !bomly_external_syft

package plugin

import (
	"slices"
	"testing"

	"github.com/anchore/syft/syft/artifact"
	syftfile "github.com/anchore/syft/syft/file"
	syftpkg "github.com/anchore/syft/syft/pkg"
	syftsbom "github.com/anchore/syft/syft/sbom"

	"github.com/bomly-dev/bomly-sdk/model"
)

// simpleLauncher builds the package Syft's PE cataloger reports for one of
// pip's vendored Windows launchers (pip/_vendor/distlib/*.exe). The official
// python:*-alpine images ship several of them; each carries the same version
// resources, so Syft reports one package per file and every one of them maps
// to the same package URL.
func simpleLauncher(realPath string) syftpkg.Package {
	p := syftpkg.Package{
		Name:      "Simple Launcher",
		Version:   "1.1.0.14",
		Type:      syftpkg.BinaryPkg,
		FoundBy:   "pe-binary-package-cataloger",
		Locations: syftfile.NewLocationSet(syftfile.NewLocation(realPath)),
	}
	p.SetID()
	return p
}

// TestGraphFromSyftSBOMFoldsPackagesSharingAPackageURL pins the fold for two
// Syft packages that mint one node identity: they become one node carrying
// every location, an edge naming either Syft package lands on it, and an edge
// between the two is dropped rather than made a self-dependency. Before
// the fold, the second package aborted the whole scan with "graph node
// already exists".
func TestGraphFromSyftSBOMFoldsPackagesSharingAPackageURL(t *testing.T) {
	const vendored = "/usr/local/lib/python3.13/site-packages/pip/_vendor/distlib/"
	t32 := simpleLauncher(vendored + "t32.exe")
	t64 := simpleLauncher(vendored + "t64.exe")
	if t32.ID() == t64.ID() {
		t.Fatal("fixture: the two launchers must be distinct Syft packages")
	}

	pip := syftpkg.Package{
		Name:    "pip",
		Version: "25.3",
		Type:    syftpkg.PythonPkg,
		PURL:    "pkg:pypi/pip@25.3",
	}
	pip.SetID()

	sb := &syftsbom.SBOM{
		Artifacts: syftsbom.Artifacts{
			Packages: syftpkg.NewCollection(pip, t32, t64),
		},
		Relationships: []artifact.Relationship{
			{From: t32, To: pip, Type: artifact.DependencyOfRelationship},
			{From: t64, To: pip, Type: artifact.DependencyOfRelationship},
			// After the fold this names one node at both ends; it must be
			// dropped, not turned into a self-dependency error.
			{From: t32, To: t64, Type: artifact.DependencyOfRelationship},
		},
	}

	g, err := graphFromSyftSBOM(sb)
	if err != nil {
		t.Fatalf("graphFromSyftSBOM: %v", err)
	}
	if g.Size() != 2 {
		t.Fatalf("graph size = %d, want 2 (pip and one folded launcher)", g.Size())
	}

	launcher := nodeByName(t, g, "Simple Launcher")
	if got, want := launcher.NodeID(), "pkg:binary/Simple%20Launcher@1.1.0.14"; got != want {
		t.Errorf("launcher node ID = %q, want %q", got, want)
	}
	var paths []string
	for _, loc := range launcher.Locations {
		paths = append(paths, loc.RealPath)
	}
	slices.Sort(paths)
	if want := []string{vendored + "t32.exe", vendored + "t64.exe"}; !slices.Equal(paths, want) {
		t.Errorf("launcher locations = %q, want both launchers %q", paths, want)
	}

	deps, err := g.DirectDependencies(nodeByName(t, g, "pip").NodeID())
	if err != nil {
		t.Fatalf("dependencies(pip): %v", err)
	}
	if len(deps) != 1 || deps[0].NodeID() != launcher.NodeID() {
		t.Errorf("pip dependencies = %v, want the one folded launcher", nodeIDs(deps))
	}

	// The manifest-scoped container is what the detector returns; it must
	// build from the folded graph too.
	container, err := graphContainerFromSyftSBOM(sb, model.PackageManager("binary"))
	if err != nil {
		t.Fatalf("graphContainerFromSyftSBOM: %v", err)
	}
	if len(container.Entries) == 0 {
		t.Fatal("container has no entries")
	}
}

func nodeIDs[T model.GraphNode](nodes []T) []string {
	out := make([]string, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, n.NodeID())
	}
	return out
}
