package proxy

import (
	"io"
	"net"
	"sync"
	"time"
)

// idleConn 每次读写都刷新空闲截止时间。
type idleConn struct {
	net.Conn
	idle time.Duration
}

func (c *idleConn) touch() { c.Conn.SetDeadline(time.Now().Add(c.idle)) }

func (c *idleConn) Read(p []byte) (int, error) {
	c.touch()
	return c.Conn.Read(p)
}

func (c *idleConn) Write(p []byte) (int, error) {
	c.touch()
	return c.Conn.Write(p)
}

// Pipe 双向转发直到任一侧结束，返回两个方向的字节数与持续时间。
// 任一侧出错/EOF 即关闭两侧连接（v1 不做半关闭）。
func Pipe(a, b net.Conn, idle time.Duration) (a2b, b2a int64, elapsed time.Duration) {
	start := time.Now()
	ia := &idleConn{Conn: a, idle: idle}
	ib := &idleConn{Conn: b, idle: idle}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		n, _ := io.Copy(ia, ib) // b → a
		b2a = n
		a.Close()
		b.Close()
	}()
	go func() {
		defer wg.Done()
		n, _ := io.Copy(ib, ia) // a → b
		a2b = n
		a.Close()
		b.Close()
	}()
	wg.Wait()
	return a2b, b2a, time.Since(start)
}
