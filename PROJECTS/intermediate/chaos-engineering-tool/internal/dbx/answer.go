/*
©AngelaMos | 2026
answer.go

Turns the error of a database into what it says about the credential

classify() goes by the error code and quotes the database's own message. An
error is an answer only if it is about the credential. A database that is full
or stopping is Unreachable, and an error that khaos does not know is Unknown, so
neither looks like a refusal. An expired password is Expired on MySQL, which
refuses the login, MustReset on MariaDB, which refuses the first query, and just
Refused on PostgreSQL.

Key exports:
  Answer, Result - What was said, with the message and the error
  Decided - Whether it says anything about the credential

Connects to:
  session.go - asks the database, and decides itself what is Terminated
  credtier.go - dispositionOf() turns an Answer into what the verdict counts
*/

package dbx

import (
	"errors"
	"fmt"
	"strings"

	"github.com/go-sql-driver/mysql"
	"github.com/lib/pq"
)

type Answer string

const (
	Unknown Answer = "unknown"

	Served  Answer = "served"
	Refused Answer = "refused"
	Locked  Answer = "locked"

	Expired   Answer = "expired"
	MustReset Answer = "must-reset"

	Terminated Answer = "terminated"

	Unreachable Answer = "unreachable"

	Misconfigured Answer = "misconfigured"
)

const (
	codeInvalidPassword = "28P01"
	codeNotPermitted    = "28000"
	codeBadCatalog      = "3D000"
	codeBadRole         = "42704"

	classNoResources = "53"
	classIntervened  = "57"

	numberAccessDenied  = 1045
	numberLockedMySQL   = 3118
	numberLockedMariaDB = 4151
	numberMustReset     = 1820
	numberMustChange    = 1862
	numberNoSuchDB      = 1049
	numberDBAccess      = 1044
	numberNoSuchThread  = 1094

	numberOutOfMemory     = 1037
	numberNoConnection    = 1040
	numberOutOfResources  = 1041
	numberShuttingDown    = 1053
	numberHostBlocked     = 1129
	numberNoThread        = 1135
	numberUserConnections = 1203
	numberUserResources   = 1226
	numberOffline         = 3032

	detailServed = "the engine accepted the credential and answered a query"

	detailRefusedPostgres = "%s; PostgreSQL returns this same message for a wrong password, for a credential whose validity has passed and for a role that does not exist, so khaos cannot resolve which from the client side"

	detailRefused    = "%s"
	detailTerminated = "the engine closed this session while remaining reachable to khaos's own administrative connection: %s"
	detailLocked     = "the account is locked or not permitted to log in: %s"
	detailMustReset  = "the credential authenticated and then refused to execute until it is reset: %s"

	detailExpired = "the engine refused the connection outright because the credential has expired: %s"

	detailUnreachable = "khaos could not reach the engine at all: %s"
	detailTurnedAway  = "the engine is serving nobody new or is stopping, which says nothing about the credential: %s"
	detailUnread      = "the engine answered with an error khaos does not read as a statement about the credential: %s"
	detailKhaosFault  = "khaos's own connection details are wrong rather than the credential: %s"
)

type Result struct {
	Answer  Answer
	Detail  string
	Err     error
	Version string
}

func (r Result) Decided() bool {
	switch r.Answer {
	case Served, Refused, Locked, Expired, MustReset, Terminated:
		return true
	default:
		return false
	}
}

func served() Result {
	return Result{Answer: Served, Detail: detailServed}
}

func classify(engine Engine, err error) Result {
	if err == nil {
		return served()
	}

	if engine.MySQLFamily() {
		return classifyMySQL(err)
	}

	return classifyPostgres(err)
}

func classifyPostgres(err error) Result {
	var pgErr *pq.Error
	if errors.As(err, &pgErr) {
		switch code := string(pgErr.Code); code {
		case codeInvalidPassword:
			return Result{
				Answer: Refused,
				Detail: fmt.Sprintf(detailRefusedPostgres, pgErr.Message),
				Err:    err,
			}
		case codeNotPermitted:
			return Result{
				Answer: Locked,
				Detail: fmt.Sprintf(detailLocked, pgErr.Message),
				Err:    err,
			}
		case codeBadCatalog, codeBadRole:
			return Result{
				Answer: Misconfigured,
				Detail: fmt.Sprintf(detailKhaosFault, pgErr.Message),
				Err:    err,
			}
		default:
			if strings.HasPrefix(code, classNoResources) ||
				strings.HasPrefix(code, classIntervened) {
				return turnedAway(pgErr.Message, err)
			}
			return unread(err)
		}
	}

	return transport(err)
}

func classifyMySQL(err error) Result {
	var myErr *mysql.MySQLError
	if errors.As(err, &myErr) {
		switch myErr.Number {
		case numberAccessDenied:
			return Result{
				Answer: Refused,
				Detail: fmt.Sprintf(detailRefused, myErr.Message),
				Err:    err,
			}
		case numberLockedMySQL, numberLockedMariaDB:
			return Result{
				Answer: Locked,
				Detail: fmt.Sprintf(detailLocked, myErr.Message),
				Err:    err,
			}
		case numberMustChange:
			return Result{
				Answer: Expired,
				Detail: fmt.Sprintf(detailExpired, myErr.Message),
				Err:    err,
			}
		case numberMustReset:
			return Result{
				Answer: MustReset,
				Detail: fmt.Sprintf(detailMustReset, myErr.Message),
				Err:    err,
			}
		case numberNoSuchDB, numberDBAccess:
			return Result{
				Answer: Misconfigured,
				Detail: fmt.Sprintf(detailKhaosFault, myErr.Message),
				Err:    err,
			}
		case numberOutOfMemory, numberNoConnection, numberOutOfResources,
			numberShuttingDown, numberHostBlocked, numberNoThread,
			numberUserConnections, numberUserResources, numberOffline:
			return turnedAway(myErr.Message, err)
		default:
			return unread(err)
		}
	}

	return transport(err)
}

func transport(err error) Result {
	return Result{
		Answer: Unreachable,
		Detail: fmt.Sprintf(detailUnreachable, err),
		Err:    err,
	}
}

func turnedAway(message string, err error) Result {
	return Result{
		Answer: Unreachable,
		Detail: fmt.Sprintf(detailTurnedAway, message),
		Err:    err,
	}
}

func unread(err error) Result {
	return Result{
		Answer: Unknown,
		Detail: fmt.Sprintf(detailUnread, err),
		Err:    err,
	}
}
