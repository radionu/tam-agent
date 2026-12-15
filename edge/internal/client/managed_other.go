//go:build !linux

package client

import "fmt"

func SupervisorMain() { fmt.Println("Linux is required") }
func RuntimeMain()    { fmt.Println("Linux is required") }
