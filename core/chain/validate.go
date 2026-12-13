// Package chain validates detours and nested groups before activation.
package chain

import "fmt"

type Node struct {
	Tag string
	Via []string
}

func Validate(nodes []Node) error {
	edges := map[string][]string{}
	for _, n := range nodes {
		if _, ok := edges[n.Tag]; ok || n.Tag == "" {
			return fmt.Errorf("empty or duplicate tag")
		}
		edges[n.Tag] = n.Via
	}
	state := map[string]int{}
	var visit func(string) error
	visit = func(id string) error {
		switch state[id] {
		case 1:
			return fmt.Errorf("cycle at %q", id)
		case 2:
			return nil
		}
		next, ok := edges[id]
		if !ok {
			return fmt.Errorf("missing path %q", id)
		}
		state[id] = 1
		for _, child := range next {
			if err := visit(child); err != nil {
				return err
			}
		}
		state[id] = 2
		return nil
	}
	for id := range edges {
		if err := visit(id); err != nil {
			return err
		}
	}
	return nil
}
