// Package tfutil holds the rules every resource shares: the namespace
// attribute, the import ID and the resource identity, the validators that
// repeat the server's rules, the duration type, the comparison of what a read
// returns with the state, and SaveCreated. It is schema pieces only: it calls
// no Warden endpoint, so it imports neither the api nor wardenclient.
package tfutil
