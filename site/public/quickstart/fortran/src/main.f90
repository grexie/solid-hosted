module app
  implicit none
contains
  function handle_request() result(resp)
    character(len=256) :: custom, qname, hdr, body, greeting, resp
    custom = getenv("GREETING")
    qname = http_query("name")
    hdr = http_header("x-test-header")
    body = http_body()

    if (len(custom) > 0) then
      greeting = custom
    else if (len(qname) > 0) then
      greeting = "Hello, " // qname // "!"
    else
      greeting = "Hello from Solid!"
    end if

    resp = greeting // new_line('a')
    if (len(hdr) > 0) then
      resp = resp // "X-Test-Header: " // hdr // new_line('a')
    end if
    if (len(body) > 0) then
      resp = resp // "Body: " // body // new_line('a')
    end if
  end function handle_request
end module app

program main
  use app
  print *, handle_request()
end program main
