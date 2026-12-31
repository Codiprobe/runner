package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/codiprobe/runner/openapi"
)

const importTime = 20 * time.Second

// importOpenAPI makes a draft of the requests for codiprobe access or live from an OpenAPI 3 description. It asks nothing of the
// network. A person fills in whose record each address is.
func importOpenAPI(ctx context.Context, args []string, out io.Writer) error {
	var file, base, to string
	err := parse("import openapi", args, out, func(fs *flag.FlagSet) {
		fs.StringVar(&file, "file", "", "")
		fs.StringVar(&base, "base", "", "")
		fs.StringVar(&to, "out", "input.json", "")
	})
	switch {
	case err != nil:
		return err
	case file == "" || base == "":
		return errors.New("--file and --base are required: the description, and where the application runs, such as http://localhost:3000")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	// The YAML parser can't be stopped, and a file can be made to keep it busy for minutes. The program ends after an error here.
	type outcome struct {
		draft *openapi.Draft
		err   error
	}
	done := make(chan outcome, 1)
	go func() {
		d, err := openapi.Import(data, base)
		done <- outcome{d, err}
	}()
	var d *openapi.Draft
	select {
	case o := <-done:
		if o.err != nil {
			return o.err
		}
		d = o.draft
	case <-ctx.Done():
		return errInterrupted
	case <-time.After(importTime):
		return fmt.Errorf("the description can't be read within %s", importTime)
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(map[string]any{"requests": d.Requests}); err != nil {
		return err
	}
	// Never over an existing file: a person may have filled it in.
	f, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b.Bytes())
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	fmt.Fprintf(out, "%d requests in %s. Fill in %s: an owner is the test account that the record belongs to, an id is one of its records.\n", len(d.Requests), to, openapi.Fill)
	for _, m := range d.Missing {
		fmt.Fprintln(out, " ", m)
	}
	for _, l := range d.LeftOut {
		fmt.Fprintln(out, "Not imported:", l)
	}
	fmt.Fprintln(out, "Remove the requests you don't want to test. Login headers are not imported: they belong in the accounts file.")
	return nil
}

// filledIn refuses a draft that still has blanks: they would be asked for as they are, and prove nothing.
func filledIn(input []byte) error {
	var in struct {
		Requests []openapi.Request `json:"requests"`
	}
	if json.Unmarshal(input, &in) != nil {
		return nil // another kind of input; the engine judges it
	}
	open := 0
	for _, r := range in.Requests {
		if strings.Contains(r.URL, openapi.Fill) || r.Owner == openapi.Fill {
			open++
		}
	}
	if open > 0 {
		return fmt.Errorf("%d of %d requests in the input still have a %s: fill them in, or remove them", open, len(in.Requests), openapi.Fill)
	}
	return nil
}
