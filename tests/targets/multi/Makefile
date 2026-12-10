# Built as: make CC=rn2-cc  (the classic ./configure && make flow)
CFLAGS ?= -O2
OBJS = main.o parse.o
prog: $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS)
%.o: %.c parse.h
	$(CC) $(CFLAGS) -c $< -o $@
clean:
	rm -f prog $(OBJS)
