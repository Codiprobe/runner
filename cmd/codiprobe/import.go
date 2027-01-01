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

// importRequests makes a draft of the requests for codiprobe access or live from an OpenAPI 3 description (from is "openapi") or the
// routes of a Laravel application ("laravel"). It asks nothing of the
// network. A person fills in whose record each address is.
func importRequests(ctx context.Context, from string, args []string, out io.Writer) error {
	var file, base, to, idsFile string
	var personal bool
	var only []string
	err := parse("import "+from, args, out, func(fs *flag.FlagSet) {
		fs.StringVar(&file, "file", "", "")
		fs.StringVar(&base, "base", "", "")
		fs.StringVar(&to, "out", "input.json", "")
		fs.StringVar(&idsFile, "ids", "", "")
		fs.Func("only", "", func(p string) error {
			if !strings.HasPrefix(p, "/") {
				return errors.New("must start with /")
			}
			only = append(only, p)
			return nil
		})
		fs.BoolVar(&personal, "personal", false, "")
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
		read := openapi.Import
		if from == "laravel" {
			read = openapi.Laravel
		}
		d, err := read(data, base)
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
	if len(only) > 0 {
		if err := d.Only(only); err != nil {
			return err
		}
	}
	if idsFile != "" || personal {
		var ids map[string]map[string]string
		if idsFile != "" {
			if ids, err = readIDs(idsFile); err != nil {
				return err
			}
		}
		if err := d.FillIn(ids, personal); err != nil {
			return err
		}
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
	fmt.Fprintf(out, "%d requests in %s.", len(d.Requests), to)
	if len(d.Missing) > 0 {
		fmt.Fprintf(out, " Fill in %s in %d of them: an owner is the test account that the record belongs to, an id is one of its records.", openapi.Fill, len(d.Missing))
	}
	fmt.Fprintln(out)
	for _, m := range d.Missing {
		fmt.Fprintln(out, " ", m)
	}
	for _, l := range d.LeftOut {
		fmt.Fprintln(out, "Not imported:", l)
	}
	fmt.Fprintln(out, "Remove the requests you don't want to test. Login headers are not imported: they belong in the accounts file.")
	return nil
}

// readIDs reads which records belong to which account: {"alice": {"order": "1"}}. A number may be written as one.
func readIDs(path string) (map[string]map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var in map[string]map[string]any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if dec.Decode(&in) != nil || len(in) == 0 {
		return nil, errors.New(`the file with ids must look like {"alice": {"order": "1"}, "bob": {"order": "2"}}`)
	}
	ids := map[string]map[string]string{}
	for account, of := range in {
		ids[account] = map[string]string{}
		for name, v := range of {
			switch v := v.(type) {
			case string:
				ids[account][name] = v
			case json.Number:
				ids[account][name] = v.String()
			default:
				return nil, fmt.Errorf("the id %q of %q must be a text or a number", name, account)
			}
		}
	}
	return ids, nil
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
