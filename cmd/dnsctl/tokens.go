package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"unicode"

	"github.com/mycophonic/primordium/fault"
)

// The tokens, by the name of the variable that holds each. A name with
// fileSuffix appended is the variable that names a file holding it instead.
const (
	envDesec       = "DESEC_API_TOKEN"
	envDesecCreate = "DESEC_CREATE_TOKEN"
	envDesecAdmin  = "DESEC_ADMIN_TOKEN"
	envGandi       = "GANDI_PERSONAL_ACCESS_TOKEN"
	fileSuffix     = "_FILE"
)

// tokenFileLimit bounds what a token file hands over. No token comes near
// it, and a path that is not a token file is refused, not read whole.
const tokenFileLimit = 4096

// token returns the token named name: the variable's value, or the content
// of the file the variable with fileSuffix names, less its trailing newline.
// With neither set it is empty, for the caller to judge. Both set is
// refused: one of the two is stale, and nothing says which.
//
// A token is never a flag. An argument is in the process table, for every
// user of the machine to read, and in the shell's history; the environment
// is this user's alone, and a file's content is in neither. No error from
// here carries a token or a part of one, nor the path a file variable
// held: a token put there by mistake, `$(…)` typed for `<(…)`, would come
// back in the message. The variable's name says which file it was.
func (root *rootCommand) token(name string) (string, error) {
	source := name
	value, path := root.env(name), root.env(name+fileSuffix)

	switch {
	case value != "" && path != "":
		return "", fmt.Errorf("%w: %s and %s%s are both set", fault.ErrInvalidArgument, name, name, fileSuffix)
	case path != "":
		source = name + fileSuffix

		read, err := readToken(path)
		if err != nil {
			return "", fmt.Errorf("%s: %w", source, err)
		}

		value = read
	default:
	}

	// A token goes into a request header whole, and both services make
	// theirs of ASCII letters and digits. A space or a newline in one is a
	// file that is not a token, or two tokens in one; a byte order mark, a
	// no-break space or bytes that are not text are an editor's or an
	// encoding's doing. Sent, each would come back as a 401 that names
	// nothing.
	if strings.ContainsFunc(value, func(r rune) bool { return r <= ' ' || r >= unicode.MaxASCII }) {
		return "", fmt.Errorf(
			"%w: %s does not hold one token: it has a space, a newline or a character that is not printable ASCII",
			fault.ErrInvalidArgument, source,
		)
	}

	return value, nil
}

// required is token for a token the command cannot run without.
func (root *rootCommand) required(name string) (string, error) {
	value, err := root.token(name)
	if err != nil {
		return "", err
	}

	if value == "" {
		return "", fmt.Errorf("%w: %s is not set, nor %s%s", fault.ErrMissingRequirements, name, name, fileSuffix)
	}

	return value, nil
}

// readToken reads a token file. The path may be anything that reads as a
// file: a regular file, or the descriptor a shell's process substitution
// hands over, which is read once and never touches a disk. Its errors do
// not name the path (see token).
func readToken(path string) (string, error) {
	file, err := os.Open(path) // #nosec G304 -- the path is the operator's own, from the environment
	if err != nil {
		return "", fmt.Errorf("%w: %w", fault.ErrReadFailure, cause(err))
	}

	defer func() { _ = file.Close() }()

	data, err := io.ReadAll(io.LimitReader(file, tokenFileLimit+1))
	if err != nil {
		return "", fmt.Errorf("%w: %w", fault.ErrReadFailure, cause(err))
	}

	if len(data) > tokenFileLimit {
		return "", fmt.Errorf(
			"%w: the file holds more than %d bytes, which no token does",
			fault.ErrInvalidArgument, tokenFileLimit,
		)
	}

	value := strings.TrimRight(string(data), "\r\n")
	if value == "" {
		return "", fmt.Errorf("%w: the file is empty", fault.ErrInvalidArgument)
	}

	return value, nil
}

// cause is a file error without the path the os package puts in it.
func cause(err error) error {
	if pathErr, ok := errors.AsType[*fs.PathError](err); ok {
		return pathErr.Err
	}

	return err
}
