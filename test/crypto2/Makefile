CXX = g++
CXXFLAGS = -std=c++17 -Wall -Wextra
INCLUDES = -I../../include
LIBS = -llea_x86_64 -lssl -lcrypto
LDFLAGS = -L../../lib/lea

SRCS = crypto_key_manager.cpp openssl_utils.cpp main.cpp
OBJS = $(SRCS:.cpp=.o)
TARGET = crypto_key_manager_test

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CXX) $(OBJS) -o $(TARGET) $(LDFLAGS) $(LIBS)

%.o: %.cpp
	$(CXX) $(CXXFLAGS) $(INCLUDES) -c $< -o $@

clean:
	rm -f $(OBJS) $(TARGET)