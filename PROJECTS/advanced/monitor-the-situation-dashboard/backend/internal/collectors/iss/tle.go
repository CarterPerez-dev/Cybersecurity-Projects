/*
©AngelaMos | 2026
tle.go

Checks the two lines of orbital elements before anybody computes with them

The format has fixed columns, and each line ends with a checksum of its digits.
go-satellite checks neither. It ends the whole process at a number that it
cannot read, and panics at a line that is too short or at the 366th day of an
ordinary year. So parseTLE lets no such line through.

Connects to:
  client.go - checks what CelesTrak has sent, and how old it is
  propagator.go - LoadTLE() checks the lines before it uses them
*/

package iss

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"time"
)

const (
	tleAngle = `(?:  \d| \d\d|\d{3})\.\d{4}`

	firstYearOfThe1900s = 57
	day                 = 24 * time.Hour
)

var (
	tleLine1 = regexp.MustCompile(`^1 (\d{5})[UCS ] [ -~]{8} ` +
		`(\d{5}\.\d{8}) [ +-]\.\d{8} [ +-]\d{5}[+-]\d ` +
		`[ +-]\d{5}[+-]\d \d [ \d]{4}\d$`)

	tleLine2 = regexp.MustCompile(`^2 (\d{5}) ` + tleAngle + ` ` + tleAngle +
		` \d{7} ` + tleAngle + ` ` + tleAngle +
		` (?: \d|\d\d)\.\d{8}[ \d]{5}\d$`)
)

func parseTLE(
	line1, line2 string,
) (satellite string, epoch time.Time, err error) {
	first := tleLine1.FindStringSubmatch(line1)
	second := tleLine2.FindStringSubmatch(line2)
	switch {
	case first == nil || second == nil:
		return "", time.Time{}, errors.New("not the columns of a TLE")
	case !hasChecksum(line1) || !hasChecksum(line2):
		return "", time.Time{}, errors.New("wrong checksum")
	case first[1] != second[1]:
		return "", time.Time{}, fmt.Errorf(
			"lines about satellites %s and %s", first[1], second[1])
	}
	epoch, err = parseEpoch(first[2])
	return first[1], epoch, err
}

func hasChecksum(line string) bool {
	last := len(line) - 1
	sum := 0
	for _, char := range line[:last] {
		switch {
		case char >= '0' && char <= '9':
			sum += int(char - '0')
		case char == '-':
			sum++
		}
	}
	return strconv.Itoa(sum%10) == line[last:]
}

func parseEpoch(text string) (time.Time, error) {
	var year int
	var days float64
	if _, err := fmt.Sscanf(text, "%2d%f", &year, &days); err != nil {
		return time.Time{}, fmt.Errorf("epoch %s: %w", text, err)
	}
	year += 1900
	if year < 1900+firstYearOfThe1900s {
		year += 100
	}
	epoch := time.Date(year, time.January, 1, 0, 0, 0, 0, time.UTC).
		Add(time.Duration((days - 1) * float64(day)))
	if epoch.Year() != year {
		return time.Time{}, fmt.Errorf("epoch %s: no such day", text)
	}
	return epoch, nil
}
