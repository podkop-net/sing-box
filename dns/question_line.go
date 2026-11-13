package dns

import (
	mDNS "github.com/miekg/dns"
)

// QuestionLine is a question as a log line shows it (FormatQuestion), formatted only when a logger
// formats it: the path of every query must not pay for a line its level drops.
type QuestionLine struct {
	Question mDNS.Question
}

func (l QuestionLine) String() string {
	return FormatQuestion(l.Question.String())
}

// RecordLine is a record of an answer as a log line shows it (its type, then FormatQuestion of the
// record), formatted only when a logger formats it. Every answer is logged record by record at
// info, cached answers too, and a level above info drops those lines: the text of each record
// must not be built first.
type RecordLine struct {
	Record mDNS.RR
}

func (l RecordLine) String() string {
	return mDNS.Type(l.Record.Header().Rrtype).String() + " " + FormatQuestion(l.Record.String())
}
