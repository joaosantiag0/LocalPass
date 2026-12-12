// localpass-nmh é o Native Messaging host registrado no Chrome.
//
// Ele é uma ponte fina: repassa frames JSON length-prefixed entre stdin/stdout
// (protocolo do Chrome) e o unix domain socket do daemon LocalPass. Toda a
// lógica de cofre fica no daemon; se ele não estiver rodando, este binário
// tenta iniciá-lo e, se não conseguir, responde app_offline para a extensão.
package main

import (
	"log"
	"os"

	"github.com/joaosantiago/localpass/internal/nativehost"
)

func main() {
	if err := nativehost.RunBridge(os.Stdin, os.Stdout); err != nil {
		log.Printf("localpass-nmh: %v", err)
		os.Exit(1)
	}
}
