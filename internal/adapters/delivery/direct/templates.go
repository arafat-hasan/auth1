package direct

import (
	"bytes"
	"errors"
	"fmt"
	htemplate "html/template"
	"io"
	"io/fs"
	"log/slog"
	"path"
	"slices"
	"strings"
	ttemplate "text/template"

	"github.com/arafat-hasan/auth1/internal/domain/message"
)

// The template files of a locale directory (TDD-06 §8.2): the email set is all of subject.txt,
// body.txt and body.html; SMS is sms.txt. A locale holds either or both.
const (
	fileSubject = "subject.txt"
	fileText    = "body.txt"
	fileHTML    = "body.html"
	fileSMS     = "sms.txt"
)

var (
	// ErrNoTemplate is Render's answer for a type with no template for the channel, in the
	// locale or the default locale.
	ErrNoTemplate = errors.New("no template")
	// ErrRender is a template that failed to render, or a subject that is not one line. It never
	// holds a variable's value.
	ErrRender = errors.New("template failed")
)

// set is one locale directory's templates; a nil field is a file it does not have.
type set struct {
	subject, text, sms *ttemplate.Template
	html               *htemplate.Template
}

// has reports whether the set holds ch's templates.
func (s *set) has(ch message.Channel) bool {
	switch ch {
	case message.Email:
		return s.subject != nil
	case message.SMS:
		return s.sms != nil
	}
	return false
}

// Templates are the message templates of templates_dir, parsed once (TDD-06 §8.2): by message
// type, then locale. They are safe for concurrent use.
type Templates struct {
	defaultLocale string
	sets          map[string]map[string]*set
}

// LoadTemplates parses every template in fsys, laid out as <type>/<locale>/<file>, with missing
// keys an error. Names starting with a dot are skipped, as a ConfigMap mount's ..data entries,
// and symbolic links are followed. A locale directory with part of the email set, no template or
// a file it does not know, a template that does not parse, or no template at all, is an error
// naming the path.
func LoadTemplates(fsys fs.FS, defaultLocale string) (*Templates, error) {
	t := &Templates{defaultLocale: defaultLocale, sets: map[string]map[string]*set{}}
	types, err := dirs(fsys, ".")
	if err != nil {
		return nil, err
	}
	for _, typ := range types {
		locales, err := dirs(fsys, typ)
		if err != nil {
			return nil, err
		}
		for _, locale := range locales {
			s, err := loadSet(fsys, path.Join(typ, locale))
			if err != nil {
				return nil, err
			}
			if t.sets[typ] == nil {
				t.sets[typ] = map[string]*set{}
			}
			t.sets[typ][locale] = s
		}
	}
	if len(t.sets) == 0 {
		return nil, errors.New("templates: no templates found")
	}
	return t, nil
}

// dirs returns the names of dir's directories, skipping names that start with a dot; any other
// entry is an error.
func dirs(fsys fs.FS, dir string) ([]string, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, fmt.Errorf("templates: %w", err)
	}
	var out []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
		p := path.Join(dir, e.Name())
		st, err := fs.Stat(fsys, p) // follows a symbolic link
		if err != nil {
			return nil, fmt.Errorf("templates: %w", err)
		}
		if !st.IsDir() {
			return nil, fmt.Errorf("templates: %s: not a directory", p)
		}
		out = append(out, e.Name())
	}
	return out, nil
}

// loadSet parses the templates of one locale directory.
func loadSet(fsys fs.FS, dir string) (*set, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, fmt.Errorf("templates: %w", err)
	}
	s := &set{}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		p := path.Join(dir, name)
		if !slices.Contains([]string{fileSubject, fileText, fileHTML, fileSMS}, name) {
			return nil, fmt.Errorf("templates: %s: not a template file (%s, %s, %s or %s)", p, fileSubject, fileText, fileHTML, fileSMS)
		}
		data, err := fs.ReadFile(fsys, p)
		if err != nil {
			return nil, fmt.Errorf("templates: %w", err)
		}
		if name == fileHTML {
			if s.html, err = htemplate.New(name).Option("missingkey=error").Parse(string(data)); err != nil {
				return nil, fmt.Errorf("templates: %s: does not parse", p)
			}
			continue
		}
		tm, err := ttemplate.New(name).Option("missingkey=error").Parse(string(data))
		if err != nil {
			return nil, fmt.Errorf("templates: %s: does not parse", p)
		}
		switch name {
		case fileSubject:
			s.subject = tm
		case fileText:
			s.text = tm
		case fileSMS:
			s.sms = tm
		}
	}
	email := 0
	for _, present := range []bool{s.subject != nil, s.text != nil, s.html != nil} {
		if present {
			email++
		}
	}
	switch {
	case email != 0 && email != 3:
		return nil, fmt.Errorf("templates: %s: an email needs %s, %s and %s", dir, fileSubject, fileText, fileHTML)
	case email == 0 && s.sms == nil:
		return nil, fmt.Errorf("templates: %s: no templates (%s, %s and %s for email, %s for SMS)", dir, fileSubject, fileText, fileHTML, fileSMS)
	}
	return s, nil
}

// Has reports whether typ has templates for ch in locale itself, without falling back.
func (t *Templates) Has(typ, locale string, ch message.Channel) bool {
	s := t.sets[typ][locale]
	return s != nil && s.has(ch)
}

// Rendered is a rendered message: Subject, Text and HTML for email, Text alone for SMS. It
// formats and logs without its text, which holds resolved values.
type Rendered struct {
	Subject, Text, HTML string
}

// String describes the message without its text.
func (Rendered) String() string { return "Rendered{…}" }

// GoString is String.
func (r Rendered) GoString() string { return r.String() }

// Format writes String for every verb.
func (r Rendered) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, r.String()) }

// LogValue implements slog.LogValuer with String.
func (r Rendered) LogValue() slog.Value { return slog.StringValue(r.String()) }

// Render renders typ for ch with vars, from locale's templates, else the default locale's. It is
// ErrNoTemplate when neither has them, and ErrRender, naming the file but no value, when a
// template fails (a missing variable) or the subject is not one line. The final line breaks of
// the subject and of an SMS, which an editor adds to the file, are dropped.
func (t *Templates) Render(typ, locale string, ch message.Channel, vars map[string]any) (Rendered, error) {
	s, used := t.sets[typ][locale], locale
	if s == nil || !s.has(ch) {
		s, used = t.sets[typ][t.defaultLocale], t.defaultLocale
	}
	if s == nil || !s.has(ch) {
		return Rendered{}, fmt.Errorf("%s by %s: %w", typ, ch, ErrNoTemplate)
	}
	where := func(file string) error { return fmt.Errorf("%w: %s/%s/%s", ErrRender, typ, used, file) }
	if ch == message.SMS {
		text, err := execute(s.sms, vars)
		if err != nil {
			return Rendered{}, where(fileSMS)
		}
		return Rendered{Text: strings.TrimRight(text, "\r\n")}, nil
	}
	var r Rendered
	var err error
	if r.Subject, err = execute(s.subject, vars); err != nil {
		return Rendered{}, where(fileSubject)
	}
	r.Subject = strings.TrimRight(r.Subject, "\r\n")
	if strings.ContainsAny(r.Subject, "\r\n") {
		return Rendered{}, fmt.Errorf("%w: %s/%s/%s: the subject is not one line", ErrRender, typ, used, fileSubject)
	}
	if r.Text, err = execute(s.text, vars); err != nil {
		return Rendered{}, where(fileText)
	}
	var b bytes.Buffer
	if err := s.html.Execute(&b, vars); err != nil {
		return Rendered{}, where(fileHTML)
	}
	r.HTML = b.String()
	return r, nil
}

// execute runs a text template. Its error is not passed on by the caller, since a template's
// error can quote a value.
func execute(tm *ttemplate.Template, vars map[string]any) (string, error) {
	var b bytes.Buffer
	if err := tm.Execute(&b, vars); err != nil {
		return "", err
	}
	return b.String(), nil
}
