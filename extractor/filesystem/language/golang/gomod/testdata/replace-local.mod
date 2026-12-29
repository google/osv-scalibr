require (
    golang.org/x/net v1.2.3
    github.com/BurntSushi/toml v1.0.0
    example.com/zero v0.0.0-00010101000000-000000000000
)

replace (
    golang.org/x/net v1.2.3 => ./fork/net
    example.com/zero => ./fork/zero
)
