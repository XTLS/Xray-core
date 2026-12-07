package conf

type Buildable interface {
	Build() (interface{}, error)
}
