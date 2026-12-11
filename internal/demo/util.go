package demo

import "fmt"

func itoa(i int) string { return fmt.Sprint(i) }

func sscan(s string, a, b, mask *int) (int, error) {
	var c, d int
	return fmt.Sscanf(s, "%d.%d.%d.%d/%d", a, b, &c, &d, mask)
}
